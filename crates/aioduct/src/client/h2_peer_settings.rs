use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_channel::oneshot;
use hyper::rt::{Read, ReadBuf, ReadBufCursor, Write};

use crate::http2::Http2Config;
use crate::runtime::task_group::H2DriverState;

const FRAME_HEADER_LEN: usize = 9;
const SETTING_LEN: usize = 6;
const SETTINGS_FRAME_TYPE: u8 = 0x04;
const SETTINGS_ACK_FLAG: u8 = 0x01;
const SETTINGS_ENABLE_PUSH: u16 = 0x02;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x08;
const GOAWAY_FRAME_TYPE: u8 = 0x07;
const CONFIRMATION_TIMEOUT: Duration = Duration::from_millis(200);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum H2PeerSettingsRequirement {
    NotRequired,
    Required,
}

impl H2PeerSettingsRequirement {
    pub(crate) fn is_required(self) -> bool {
        self == Self::Required
    }
}

/// Completion signal for the server's HTTP/2 connection preface.
///
/// RFC 9113 Section 3.4 requires the server's first frame to be a SETTINGS
/// frame. Hyper's client handshake can finish before that frame arrives, so
/// adaptive h2c discovery observes the transport until the peer has actually
/// supplied the complete frame.
pub(crate) struct H2PeerSettingsConfirmation {
    receiver: oneshot::Receiver<bool>,
}

impl H2PeerSettingsConfirmation {
    pub(crate) async fn accept_with_driver<R, D>(
        self,
        driver: &mut D,
    ) -> Result<(), crate::AioductError>
    where
        R: crate::runtime::RuntimeCompletion,
        D: std::future::Future<Output = Result<(), hyper::Error>> + Unpin,
    {
        use crate::AioductError;
        use std::future::Future;
        let mut confirmation = std::pin::pin!(self.confirmed_within::<R>());
        std::future::poll_fn(|cx| {
            if let Poll::Ready(confirmed) = confirmation.as_mut().poll(cx) {
                return Poll::Ready(if confirmed {
                    Ok(())
                } else {
                    Err(AioductError::HttpProtocol(
                        crate::HttpProtocolError::Http2Protocol {
                            reason_code: Some(crate::HttpProtocolError::H2_PROTOCOL_ERROR),
                            message: "HTTP/2 peer did not send a SETTINGS preface".to_owned(),
                        },
                    ))
                });
            }
            if let Poll::Ready(result) = Pin::new(&mut *driver).poll(cx) {
                return Poll::Ready(Err(match result {
                    Err(error) => AioductError::from(error),
                    Ok(()) => {
                        AioductError::HttpProtocol(crate::HttpProtocolError::ConnectionClosed {
                            message: "HTTP/2 connection ended before peer SETTINGS".to_owned(),
                        })
                    }
                }));
            }
            Poll::Pending
        })
        .await
    }

    pub(crate) async fn confirmed(self) -> bool {
        self.receiver.await.unwrap_or(false)
    }

    pub(crate) async fn confirmed_within<R: crate::runtime::RuntimeCompletion>(self) -> bool {
        let confirmation = async { Ok::<_, crate::error::AioductError>(self.confirmed().await) };
        crate::timeout::Timeout::WithTimeout {
            future: confirmation,
            sleep: crate::runtime::time::DeadlineSleep::<R>::after(CONFIRMATION_TIMEOUT),
        }
        .await
        .unwrap_or(false)
    }
}

pub(super) fn observe_h2_frames<S>(
    stream: S,
    config: Option<&Http2Config>,
    requirement: H2PeerSettingsRequirement,
    driver: Arc<H2DriverState>,
) -> (H2PeerIo<S>, Option<H2PeerSettingsConfirmation>) {
    let max_frame_size = config
        .and_then(|config| config.max_frame_size)
        .map_or(Http2Config::DEFAULT_MAX_FRAME_SIZE, |size| size as usize);
    let (settings, confirmation) = if requirement.is_required() {
        let (sender, receiver) = oneshot::channel();
        (
            Some((SettingsFrameDetector::new(max_frame_size), sender)),
            Some(H2PeerSettingsConfirmation { receiver }),
        )
    } else {
        (None, None)
    };
    (
        H2PeerIo {
            stream,
            settings,
            frames: PeerFrameObserver::default(),
            max_frame_size,
            driver: Some(driver),
        },
        confirmation,
    )
}

/// Hyper may leave its request dispatcher idle while h2 drains existing
/// streams. Observe the frame boundary even when the pool cannot submit a
/// request. Hyper remains responsible for stream errors and replay evidence.
pub(super) struct H2PeerIo<S> {
    stream: S,
    settings: Option<(SettingsFrameDetector, oneshot::Sender<bool>)>,
    frames: PeerFrameObserver,
    max_frame_size: usize,
    driver: Option<Arc<H2DriverState>>,
}

impl<S: Read + Unpin> Read for H2PeerIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut destination: ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.driver.is_none() {
            return Pin::new(&mut this.stream).poll_read(cx, destination);
        }
        if destination.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // SAFETY: reborrow only the unfilled region. Hyper's Read contract
        // preserves initialized bytes, and we inspect only the filled prefix.
        let mut source = ReadBuf::uninit(unsafe { destination.as_mut() });
        match Pin::new(&mut this.stream).poll_read(cx, source.unfilled()) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.settings.take();
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) => {}
        }
        let bytes = source.filled();
        let len = bytes.len();
        if len == 0 {
            this.settings.take();
            return Poll::Ready(Ok(()));
        }
        if let Some((detector, _)) = &mut this.settings
            && let Some(confirmed) = detector.observe(bytes)
            && let Some((_, sender)) = this.settings.take()
        {
            let _ = sender.send(confirmed);
        }
        if let Some(driver) = &this.driver {
            let mut goaway = false;
            this.frames
                .observe(bytes, this.max_frame_size, |event| match event {
                    PeerFrameEvent::Settings {
                        enable_connect_protocol,
                        invalid,
                    } => {
                        driver.record_peer_settings(enable_connect_protocol, invalid);
                        if invalid {
                            driver.stop_admission();
                        }
                    }
                    PeerFrameEvent::GoAway => {
                        goaway = true;
                    }
                });
            if goaway && let Some(driver) = this.driver.take() {
                driver.stop_admission();
            }
        }
        // SAFETY: source.filled() reports exactly the initialized bytes the
        // inner reader supplied at the current position of this cursor.
        unsafe { destination.advance(len) };
        Poll::Ready(Ok(()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerFrameEvent {
    Settings {
        enable_connect_protocol: Option<bool>,
        invalid: bool,
    },
    GoAway,
}

/// RFC 9113 sections 4.1, 6.5, and 6.8 plus RFC 8441 section 3.
///
/// Retains only the nine-byte header and a six-byte setting scratch buffer to
/// observe server SETTINGS frames (`SETTINGS_ENABLE_CONNECT_PROTOCOL`) and
/// connection-level GOAWAY frames across the lifetime of the HTTP/2 connection.
#[derive(Default)]
struct PeerFrameObserver {
    header: [u8; FRAME_HEADER_LEN],
    header_len: usize,
    remaining: usize,
    goaway: bool,
    settings: bool,
    setting: [u8; SETTING_LEN],
    setting_len: usize,
    frame_enable_connect: Option<bool>,
    frame_invalid_connect: bool,
    enable_connect_seen_one: bool,
}

impl PeerFrameObserver {
    fn observe(
        &mut self,
        mut bytes: &[u8],
        max_frame_size: usize,
        mut on_event: impl FnMut(PeerFrameEvent),
    ) {
        while !bytes.is_empty() {
            if self.remaining == 0 {
                let copied = bytes.len().min(FRAME_HEADER_LEN - self.header_len);
                self.header[self.header_len..self.header_len + copied]
                    .copy_from_slice(&bytes[..copied]);
                self.header_len += copied;
                if self.header_len < FRAME_HEADER_LEN {
                    return;
                }
                bytes = &bytes[copied..];
                self.header_len = 0;
                self.remaining = frame_length(&self.header);
                let frame_type = self.header[3];
                let flags = self.header[4];
                let id = stream_id(&self.header);
                self.goaway = frame_type == GOAWAY_FRAME_TYPE
                    && (8..=max_frame_size).contains(&self.remaining)
                    && id == 0;
                self.settings = frame_type == SETTINGS_FRAME_TYPE
                    && (flags & SETTINGS_ACK_FLAG) == 0
                    && id == 0
                    && self.remaining <= max_frame_size
                    && self.remaining.is_multiple_of(SETTING_LEN);
                self.setting_len = 0;
                self.frame_enable_connect = None;
                self.frame_invalid_connect = false;
                if self.settings && self.remaining == 0 {
                    on_event(PeerFrameEvent::Settings {
                        enable_connect_protocol: None,
                        invalid: false,
                    });
                    self.settings = false;
                }
                continue;
            }

            let consumed = bytes.len().min(self.remaining);
            if self.settings {
                for &byte in &bytes[..consumed] {
                    self.setting[self.setting_len] = byte;
                    self.setting_len += 1;
                    if self.setting_len == SETTING_LEN {
                        self.observe_setting();
                        self.setting_len = 0;
                    }
                }
            }
            self.remaining -= consumed;
            bytes = &bytes[consumed..];
            if self.remaining == 0 {
                if self.settings {
                    on_event(PeerFrameEvent::Settings {
                        enable_connect_protocol: self.frame_enable_connect,
                        invalid: self.frame_invalid_connect,
                    });
                    self.settings = false;
                }
                if self.goaway {
                    on_event(PeerFrameEvent::GoAway);
                    self.goaway = false;
                }
            }
        }
    }

    //= references/rfc/rfc8441.txt#section-3
    //# The new parameter name is SETTINGS_ENABLE_CONNECT_PROTOCOL.  The
    //# value of the parameter MUST be 0 or 1.
    //
    //= references/rfc/rfc8441.txt#section-3
    //# A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL parameter
    //# with the value of 0 after previously sending a value of 1.
    fn observe_setting(&mut self) {
        let identifier = u16::from_be_bytes([self.setting[0], self.setting[1]]);
        if identifier != SETTINGS_ENABLE_CONNECT_PROTOCOL {
            return;
        }
        let value = u32::from_be_bytes([
            self.setting[2],
            self.setting[3],
            self.setting[4],
            self.setting[5],
        ]);
        match value {
            0 => {
                if self.enable_connect_seen_one {
                    self.frame_invalid_connect = true;
                } else {
                    self.frame_enable_connect = Some(false);
                }
            }
            1 => {
                self.enable_connect_seen_one = true;
                self.frame_enable_connect = Some(true);
            }
            _ => {
                self.frame_invalid_connect = true;
            }
        }
    }
}

fn frame_length(header: &[u8; FRAME_HEADER_LEN]) -> usize {
    u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize
}

fn stream_id(header: &[u8; FRAME_HEADER_LEN]) -> u32 {
    u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff
}

impl<S> Write for H2PeerIo<S>
where
    S: Write + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, buffers)
    }
}

struct SettingsFrameDetector {
    header: [u8; FRAME_HEADER_LEN],
    header_len: usize,
    payload_remaining: Option<usize>,
    setting: [u8; SETTING_LEN],
    setting_len: usize,
    enable_connect_protocol: bool,
    receive_max_frame_size: usize,
    decided: Option<bool>,
}

impl SettingsFrameDetector {
    fn new(receive_max_frame_size: usize) -> Self {
        Self {
            header: [0; FRAME_HEADER_LEN],
            header_len: 0,
            payload_remaining: None,
            setting: [0; SETTING_LEN],
            setting_len: 0,
            enable_connect_protocol: false,
            receive_max_frame_size,
            decided: None,
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) -> Option<bool> {
        if let Some(result) = self.decided {
            return Some(result);
        }
        if self.payload_remaining.is_none() {
            let header_remaining = FRAME_HEADER_LEN - self.header_len;
            let copied = header_remaining.min(bytes.len());
            self.header[self.header_len..self.header_len + copied]
                .copy_from_slice(&bytes[..copied]);
            self.header_len += copied;
            bytes = &bytes[copied..];
            if self.header_len < FRAME_HEADER_LEN {
                return None;
            }

            let payload_len = frame_length(&self.header);
            let stream_id = stream_id(&self.header);
            let valid = self.header[3] == SETTINGS_FRAME_TYPE
                && self.header[4] & SETTINGS_ACK_FLAG == 0
                && stream_id == 0
                && payload_len <= self.receive_max_frame_size
                && payload_len.is_multiple_of(6);
            if !valid {
                self.decided = Some(false);
                return Some(false);
            }
            self.payload_remaining = Some(payload_len);
        }

        let remaining = self.payload_remaining?;
        let consumed = bytes.len().min(remaining);
        for byte in &bytes[..consumed] {
            self.setting[self.setting_len] = *byte;
            self.setting_len += 1;
            if self.setting_len == SETTING_LEN {
                let valid = self.valid_server_setting();
                self.setting_len = 0;
                if !valid {
                    self.decided = Some(false);
                    return Some(false);
                }
            }
        }

        let remaining = remaining - consumed;
        self.payload_remaining = Some(remaining);
        if remaining == 0 {
            debug_assert_eq!(self.setting_len, 0);
            self.decided = Some(true);
            Some(true)
        } else {
            None
        }
    }

    fn valid_server_setting(&mut self) -> bool {
        let identifier = u16::from_be_bytes([self.setting[0], self.setting[1]]);
        let value = u32::from_be_bytes([
            self.setting[2],
            self.setting[3],
            self.setting[4],
            self.setting[5],
        ]);
        match identifier {
            //= references/rfc/rfc9113.txt#section-6.5.2
            //# A server MUST NOT explicitly set this value to 1.  A server MAY
            //# choose to omit this setting when it sends a SETTINGS frame, but if
            //# a server does include a value, it MUST be 0.  A client MUST treat
            //# receipt of a SETTINGS frame with SETTINGS_ENABLE_PUSH set to 1 as
            //# a connection error (Section 5.4.1) of type PROTOCOL_ERROR.
            SETTINGS_ENABLE_PUSH => value == 0,
            //= references/rfc/rfc9113.txt#section-6.5.2
            //# Values above the maximum flow-control window size of 2^31-1 MUST
            //# be treated as a connection error (Section 5.4.1) of type
            //# FLOW_CONTROL_ERROR.
            SETTINGS_INITIAL_WINDOW_SIZE => value <= Http2Config::MAX_FLOW_CONTROL_WINDOW,
            //= references/rfc/rfc9113.txt#section-6.5.2
            //# The initial value is 2^14 (16,384) octets.  The value advertised
            //# by an endpoint MUST be between this initial value and the maximum
            //# allowed frame size (2^24-1 or 16,777,215 octets), inclusive.
            //# Values outside this range MUST be treated as a connection error
            //# (Section 5.4.1) of type PROTOCOL_ERROR.
            SETTINGS_MAX_FRAME_SIZE => (crate::http2::Http2Config::MIN_MAX_FRAME_SIZE
                ..=crate::http2::Http2Config::MAX_MAX_FRAME_SIZE)
                .contains(&value),
            //= references/rfc/rfc8441.txt#section-3
            //# The new parameter name is SETTINGS_ENABLE_CONNECT_PROTOCOL.  The
            //# value of the parameter MUST be 0 or 1.
            //
            //= references/rfc/rfc8441.txt#section-3
            //# A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL parameter
            //# with the value of 0 after previously sending a value of 1.
            SETTINGS_ENABLE_CONNECT_PROTOCOL => match value {
                0 => !self.enable_connect_protocol,
                1 => {
                    self.enable_connect_protocol = true;
                    true
                }
                _ => false,
            },
            // The remaining RFC 9113 settings accept the full u32 value range;
            // unknown extension settings are ignored. Duplicate identifiers
            // are processed in wire order, so every occurrence is validated.
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    use futures_util::FutureExt;
    use hyper::rt::{Read, ReadBuf, ReadBufCursor};

    use super::{
        H2PeerSettingsRequirement, PeerFrameEvent, PeerFrameObserver, SettingsFrameDetector,
        observe_h2_frames,
    };
    use crate::runtime::task_group::{H2DriverState, PeerConnectProtocolState};

    const GOAWAY: [u8; 17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

    #[test]
    fn goaway_requires_a_complete_connection_frame() {
        let mut frames = PeerFrameObserver::default();
        // A DATA payload can contain what looks exactly like a GOAWAY.
        let data = [0, 0, 17, 0, 0, 0, 0, 0, 1];
        let mut stream_scoped = GOAWAY;
        stream_scoped[8] = 1;
        let short = [0, 0, 1, 7, 0, 0, 0, 0, 0, 0];
        let mut padded = GOAWAY.to_vec();
        padded[2] += 1;
        padded[5] = 0x80; // The reserved bit does not form part of the stream ID.
        for frame in [&data[..], &GOAWAY, &stream_scoped, &short, &padded] {
            for byte in frame {
                let mut seen_goaway = false;
                frames.observe(std::slice::from_ref(byte), 16_384, |event| {
                    if event == PeerFrameEvent::GoAway {
                        seen_goaway = true;
                    }
                });
                assert!(!seen_goaway);
            }
        }
        let mut seen_goaway = false;
        frames.observe(&[42], 16_384, |event| {
            if event == PeerFrameEvent::GoAway {
                seen_goaway = true;
            }
        });
        assert!(seen_goaway);
    }

    //= references/rfc/rfc8441.txt#section-3
    //= type=test
    //# A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL parameter
    //# with the value of 0 after previously sending a value of 1.
    #[test]
    fn peer_frame_observer_tracks_enable_connect_protocol_across_settings_frames() {
        let driver = H2DriverState::default();
        assert_eq!(
            driver.peer_connect_protocol_state(),
            PeerConnectProtocolState::Pending
        );

        let mut observer = PeerFrameObserver::default();
        let empty = settings_frame(&[]);
        observer.observe(&empty, 16_384, |event| {
            if let PeerFrameEvent::Settings {
                enable_connect_protocol,
                invalid,
            } = event
            {
                driver.record_peer_settings(enable_connect_protocol, invalid);
            }
        });
        assert_eq!(
            driver.peer_connect_protocol_state(),
            PeerConnectProtocolState::Disabled
        );

        let enabled = settings_frame(&[(0x08, 1)]);
        for byte in &enabled {
            observer.observe(std::slice::from_ref(byte), 16_384, |event| {
                if let PeerFrameEvent::Settings {
                    enable_connect_protocol,
                    invalid,
                } = event
                {
                    driver.record_peer_settings(enable_connect_protocol, invalid);
                }
            });
        }
        assert_eq!(
            driver.peer_connect_protocol_state(),
            PeerConnectProtocolState::Enabled
        );

        // RFC 8441 §3: a subsequent SETTINGS reverting 1 -> 0 is invalid.
        let reverted = settings_frame(&[(0x08, 0)]);
        observer.observe(&reverted, 16_384, |event| {
            if let PeerFrameEvent::Settings {
                enable_connect_protocol,
                invalid,
            } = event
            {
                driver.record_peer_settings(enable_connect_protocol, invalid);
            }
        });
        assert_eq!(
            driver.peer_connect_protocol_state(),
            PeerConnectProtocolState::Invalid
        );
    }

    #[test]
    fn peer_read_preserves_in_place_data_and_separates_goaway_from_driver_exit() {
        struct Input<'a>(&'a [u8]);
        impl Read for Input<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                mut buf: ReadBufCursor<'_>,
            ) -> Poll<std::io::Result<()>> {
                let n = self.0.len().min(buf.remaining());
                buf.put_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Poll::Ready(Ok(()))
            }
        }

        let wire = [settings_frame(&[]), GOAWAY.to_vec(), vec![1, 2, 3]].concat();
        for split in 1..=wire.len() {
            let driver = Arc::new(H2DriverState::default());
            let (mut io, confirmation) = observe_h2_frames(
                Input(&wire),
                None,
                H2PeerSettingsRequirement::Required,
                driver.clone(),
            );
            let mut cx = Context::from_waker(Waker::noop());
            let mut observed = 0;
            for chunk in wire.chunks(split) {
                let mut storage = [MaybeUninit::uninit(); 48];
                let mut buf = ReadBuf::uninit(&mut storage[..chunk.len() + 1]);
                buf.unfilled().put_slice(&[99]);
                assert!(matches!(
                    Pin::new(&mut io).poll_read(&mut cx, buf.unfilled()),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(buf.filled()[0], 99);
                assert_eq!(&buf.filled()[1..], chunk);
                observed += chunk.len();
                assert_eq!(driver.is_draining(), observed >= 9 + GOAWAY.len());
            }
            assert_eq!(confirmation.unwrap().confirmed().now_or_never(), Some(true));
            assert!(driver.admission_closed().now_or_never().is_some());
            assert!(!driver.remote_goaway());
            assert!(driver.wait().now_or_never().is_none());
        }
    }

    fn settings_frame(settings: &[(u16, u32)]) -> Vec<u8> {
        let payload_len = settings.len() * 6;
        let mut frame = vec![0_u8; 9 + payload_len];
        frame[..3].copy_from_slice(&[
            ((payload_len >> 16) & 0xff) as u8,
            ((payload_len >> 8) & 0xff) as u8,
            (payload_len & 0xff) as u8,
        ]);
        frame[3] = 0x04;
        for (chunk, (identifier, value)) in
            frame[9..].as_chunks_mut::<6>().0.iter_mut().zip(settings)
        {
            chunk[..2].copy_from_slice(&identifier.to_be_bytes());
            chunk[2..].copy_from_slice(&value.to_be_bytes());
        }
        frame
    }

    fn detector() -> SettingsFrameDetector {
        SettingsFrameDetector::new(crate::http2::Http2Config::DEFAULT_MAX_FRAME_SIZE)
    }

    #[test]
    fn confirms_only_after_the_complete_initial_settings_frame() {
        let mut detector = detector();
        assert_eq!(detector.observe(&[0, 0, 6, 4]), None);
        assert_eq!(detector.observe(&[0, 0, 0, 0, 0, 0, 1]), None);
        assert_eq!(detector.observe(&[0, 0, 0, 100]), Some(true));
    }

    #[test]
    fn rejects_an_http1_response_head() {
        let mut detector = detector();
        assert_eq!(
            detector.observe(b"HTTP/1.1 400 Bad Request\r\n"),
            Some(false)
        );
    }

    #[test]
    fn rejects_non_settings_and_acknowledgement_prefaces() {
        let mut data = [0; 9];
        data[3] = 1;
        assert_eq!(detector().observe(&data), Some(false));

        data[3] = 4;
        data[4] = 1;
        assert_eq!(detector().observe(&data), Some(false));
    }

    #[test]
    fn rejects_invalid_settings_frame_shape() {
        let mut data = [0; 9];
        data[2] = 1;
        data[3] = 4;
        assert_eq!(detector().observe(&data), Some(false));

        data[2] = 0;
        data[8] = 1;
        assert_eq!(detector().observe(&data), Some(false));
    }

    #[test]
    fn accepts_a_fragmented_settings_frame_up_to_the_configured_receive_limit() {
        let payload_len = 16_386usize;
        let mut frame = vec![0_u8; 9 + payload_len];
        frame[..3].copy_from_slice(&[0x00, 0x40, 0x02]);
        frame[3] = 0x04;

        let mut detector = SettingsFrameDetector::new(32_768);
        for chunk in frame.chunks(997).take(frame.len().div_ceil(997) - 1) {
            assert_eq!(detector.observe(chunk), None);
        }
        let consumed = (frame.len().div_ceil(997) - 1) * 997;
        assert_eq!(detector.observe(&frame[consumed..]), Some(true));
    }

    #[test]
    fn rejects_a_settings_frame_above_the_configured_receive_limit() {
        let mut header = [0_u8; 9];
        header[..3].copy_from_slice(&[0x00, 0x40, 0x02]);
        header[3] = 0x04;

        assert_eq!(detector().observe(&header), Some(false));
    }

    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# A server MUST NOT explicitly set this value to 1.  A server MAY
    //# choose to omit this setting when it sends a SETTINGS frame, but if
    //# a server does include a value, it MUST be 0.  A client MUST treat
    //# receipt of a SETTINGS frame with SETTINGS_ENABLE_PUSH set to 1 as
    //# a connection error (Section 5.4.1) of type PROTOCOL_ERROR.
    //
    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# Values above the maximum flow-control window size of 2^31-1 MUST
    //# be treated as a connection error (Section 5.4.1) of type
    //# FLOW_CONTROL_ERROR.
    //
    //= references/rfc/rfc9113.txt#section-6.5.2
    //= type=test
    //# The initial value is 2^14 (16,384) octets.  The value advertised
    //# by an endpoint MUST be between this initial value and the maximum
    //# allowed frame size (2^24-1 or 16,777,215 octets), inclusive.
    //# Values outside this range MUST be treated as a connection error
    //# (Section 5.4.1) of type PROTOCOL_ERROR.
    //= references/rfc/rfc8441.txt#section-3
    //= type=test
    //# The new parameter name is SETTINGS_ENABLE_CONNECT_PROTOCOL.  The
    //# value of the parameter MUST be 0 or 1.
    #[test]
    fn validates_every_constrained_server_setting() {
        for invalid in [
            (0x02, 1),
            (0x02, 2),
            (0x04, 0x8000_0000),
            (0x05, 16_383),
            (0x05, 16_777_216),
            (0x08, 2),
        ] {
            assert_eq!(
                detector().observe(&settings_frame(&[invalid])),
                Some(false),
                "setting {invalid:?} must be rejected"
            );
        }

        assert_eq!(
            detector().observe(&settings_frame(&[
                (0x01, u32::MAX),
                (0x02, 0),
                (0x03, u32::MAX),
                (0x04, 0x7fff_ffff),
                (0x05, 16_384),
                (0x05, 16_777_215),
                (0x06, u32::MAX),
                (0x08, 0),
                (0x08, 1),
                (0x08, 1),
                (0xffff, u32::MAX),
            ])),
            Some(true)
        );
    }

    //= references/rfc/rfc8441.txt#section-3
    //= type=test
    //# A sender MUST NOT send a SETTINGS_ENABLE_CONNECT_PROTOCOL parameter
    //# with the value of 0 after previously sending a value of 1.
    #[test]
    fn duplicate_settings_are_processed_in_wire_order() {
        assert_eq!(
            detector().observe(&settings_frame(&[
                (0x04, 65_535),
                (0x04, 1_048_576),
                (0x05, 16_384),
                (0x05, 32_768),
            ])),
            Some(true)
        );
        assert_eq!(
            detector().observe(&settings_frame(&[(0x05, 16_383), (0x05, 16_384),])),
            Some(false),
            "a later valid duplicate cannot repair a connection error"
        );
        assert_eq!(
            detector().observe(&settings_frame(&[(0x02, 0), (0x02, 1)])),
            Some(false),
            "the final duplicate must also be validated"
        );
        assert_eq!(
            detector().observe(&settings_frame(&[(0x08, 0), (0x08, 1)])),
            Some(true),
            "ENABLE_CONNECT_PROTOCOL may transition from 0 to 1"
        );
        assert_eq!(
            detector().observe(&settings_frame(&[(0x08, 1), (0x08, 0)])),
            Some(false),
            "ENABLE_CONNECT_PROTOCOL must not transition from 1 to 0"
        );
    }

    #[test]
    fn validates_fragmented_setting_values_before_confirmation() {
        let frame = settings_frame(&[(0x04, 0x8000_0000)]);
        let mut detector = detector();
        for byte in &frame[..frame.len() - 1] {
            assert_eq!(detector.observe(std::slice::from_ref(byte)), None);
        }
        assert_eq!(detector.observe(&frame[frame.len() - 1..]), Some(false));
    }

    #[test]
    fn observe_is_idempotent_after_terminal_decision() {
        // Invalid setting must latch `Some(false)` without leaving `setting_len == 6`.
        let invalid_setting = settings_frame(&[(0x04, 0x8000_0000), (0x01, 4096)]);
        let mut bad_setting = detector();
        assert_eq!(bad_setting.observe(&invalid_setting[..15]), Some(false));
        assert_eq!(bad_setting.observe(&invalid_setting[15..]), Some(false));
        assert_eq!(bad_setting.observe(&[0, 1, 2, 3]), Some(false));

        // Invalid header must latch `Some(false)`.
        let mut bad_header = detector();
        assert_eq!(bad_header.observe(b"HTTP/1.1 200 OK\r\n\r\n"), Some(false));
        assert_eq!(bad_header.observe(&settings_frame(&[])), Some(false));

        // Valid SETTINGS frame must latch `Some(true)`.
        let mut valid = detector();
        assert_eq!(valid.observe(&settings_frame(&[(0x08, 1)])), Some(true));
        assert_eq!(valid.observe(&[0xff, 0xff, 0xff]), Some(true));
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use super::{PeerFrameEvent, PeerFrameObserver, SettingsFrameDetector};
    use crate::http2::Http2Config;
    use crate::runtime::task_group::{H2DriverState, PeerConnectProtocolState};

    pub const DEFAULT_MAX_FRAME_SIZE: usize = Http2Config::DEFAULT_MAX_FRAME_SIZE;
    pub const MAX_MAX_FRAME_SIZE: usize = Http2Config::MAX_MAX_FRAME_SIZE as usize;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzPeerFrameEvent {
        Settings {
            enable_connect_protocol: Option<bool>,
            invalid: bool,
        },
        GoAway,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzConnectProtocolState {
        Pending,
        Disabled,
        Enabled,
        Invalid,
    }

    impl From<PeerFrameEvent> for FuzzPeerFrameEvent {
        fn from(event: PeerFrameEvent) -> Self {
            match event {
                PeerFrameEvent::Settings {
                    enable_connect_protocol,
                    invalid,
                } => Self::Settings {
                    enable_connect_protocol,
                    invalid,
                },
                PeerFrameEvent::GoAway => Self::GoAway,
            }
        }
    }

    impl From<PeerConnectProtocolState> for FuzzConnectProtocolState {
        fn from(state: PeerConnectProtocolState) -> Self {
            match state {
                PeerConnectProtocolState::Pending => Self::Pending,
                PeerConnectProtocolState::Disabled => Self::Disabled,
                PeerConnectProtocolState::Enabled => Self::Enabled,
                PeerConnectProtocolState::Invalid => Self::Invalid,
            }
        }
    }

    pub struct FuzzSettingsDetector {
        inner: SettingsFrameDetector,
    }

    impl FuzzSettingsDetector {
        pub fn new(receive_max_frame_size: usize) -> Self {
            Self {
                inner: SettingsFrameDetector::new(receive_max_frame_size),
            }
        }

        pub fn observe(&mut self, bytes: &[u8]) -> Option<bool> {
            self.inner.observe(bytes)
        }
    }

    pub struct FuzzPeerFrameObserver {
        inner: PeerFrameObserver,
        driver: H2DriverState,
    }

    impl FuzzPeerFrameObserver {
        pub fn new() -> Self {
            Self {
                inner: PeerFrameObserver::default(),
                driver: H2DriverState::default(),
            }
        }

        pub fn observe(&mut self, bytes: &[u8], max_frame_size: usize) -> Vec<FuzzPeerFrameEvent> {
            let mut events = Vec::new();
            self.inner.observe(bytes, max_frame_size, |event| {
                match event {
                    PeerFrameEvent::Settings {
                        enable_connect_protocol,
                        invalid,
                    } => {
                        self.driver
                            .record_peer_settings(enable_connect_protocol, invalid);
                        if invalid {
                            self.driver.stop_admission();
                        }
                    }
                    PeerFrameEvent::GoAway => {
                        self.driver.stop_admission();
                    }
                }
                events.push(FuzzPeerFrameEvent::from(event));
            });
            events
        }

        pub fn connect_protocol_state(&self) -> FuzzConnectProtocolState {
            self.driver.peer_connect_protocol_state().into()
        }

        pub fn is_draining(&self) -> bool {
            self.driver.is_draining()
        }
    }

    impl Default for FuzzPeerFrameObserver {
        fn default() -> Self {
            Self::new()
        }
    }

    fn run_detector_chunks<'a>(
        chunks: impl IntoIterator<Item = &'a [u8]>,
        receive_max_frame_size: usize,
        stop_on_decision: bool,
    ) -> Result<Option<bool>, String> {
        let mut detector = SettingsFrameDetector::new(receive_max_frame_size);
        let mut decided = None;
        for chunk in chunks {
            let outcome = detector.observe(chunk);
            if let Some(prev) = decided {
                if outcome != Some(prev) {
                    return Err(format!(
                        "SettingsFrameDetector changed decision from Some({prev}) to {outcome:?}"
                    ));
                }
            } else if let Some(value) = outcome {
                decided = Some(value);
                if stop_on_decision {
                    break;
                }
            }
        }
        Ok(decided)
    }

    fn split_slices<'a>(data: &'a [u8], splits: &[usize]) -> Vec<&'a [u8]> {
        let mut out = Vec::with_capacity(splits.len() + 1);
        let mut offset: usize = 0;
        for &step in splits {
            let end = offset.saturating_add(step).min(data.len());
            out.push(&data[offset..end]);
            offset = end;
        }
        if offset < data.len() || out.is_empty() {
            out.push(&data[offset..]);
        }
        out
    }

    pub fn check_settings_chunk_independence(
        data: &[u8],
        receive_max_frame_size: usize,
        splits: &[usize],
    ) -> Result<Option<bool>, String> {
        let one_shot = run_detector_chunks([data], receive_max_frame_size, true)?;
        let one_shot_keep = run_detector_chunks([data], receive_max_frame_size, false)?;
        if one_shot != one_shot_keep {
            return Err(format!(
                "one-shot decision mismatch: stop={one_shot:?} vs continue={one_shot_keep:?}"
            ));
        }

        for chunk_size in [1usize, 2, 5] {
            let fixed_stop =
                run_detector_chunks(data.chunks(chunk_size), receive_max_frame_size, true)?;
            if fixed_stop != one_shot {
                return Err(format!(
                    "SettingsFrameDetector chunk_size={chunk_size} mismatch: got {fixed_stop:?}, expected {one_shot:?}"
                ));
            }
            let fixed_cont =
                run_detector_chunks(data.chunks(chunk_size), receive_max_frame_size, false)?;
            if fixed_cont != one_shot {
                return Err(format!(
                    "SettingsFrameDetector continue chunk_size={chunk_size} mismatch: got {fixed_cont:?}, expected {one_shot:?}"
                ));
            }
        }

        let variable = split_slices(data, splits);
        let var_stop = run_detector_chunks(variable.iter().copied(), receive_max_frame_size, true)?;
        if var_stop != one_shot {
            return Err(format!(
                "SettingsFrameDetector variable splits mismatch: got {var_stop:?}, expected {one_shot:?}"
            ));
        }
        let var_cont =
            run_detector_chunks(variable.iter().copied(), receive_max_frame_size, false)?;
        if var_cont != one_shot {
            return Err(format!(
                "SettingsFrameDetector variable continue mismatch: got {var_cont:?}, expected {one_shot:?}"
            ));
        }

        Ok(one_shot)
    }

    fn run_observer_chunks<'a>(
        chunks: impl IntoIterator<Item = &'a [u8]>,
        max_frame_size: usize,
    ) -> Result<(Vec<FuzzPeerFrameEvent>, FuzzConnectProtocolState, bool), String> {
        let mut observer = FuzzPeerFrameObserver::new();
        let mut events = Vec::new();
        let mut saw_invalid = false;
        let mut saw_goaway = false;
        for chunk in chunks {
            let batch = observer.observe(chunk, max_frame_size);
            for event in &batch {
                match event {
                    FuzzPeerFrameEvent::Settings { invalid: true, .. } => {
                        saw_invalid = true;
                    }
                    FuzzPeerFrameEvent::GoAway => {
                        saw_goaway = true;
                    }
                    FuzzPeerFrameEvent::Settings { invalid: false, .. } => {}
                }
            }
            if saw_invalid {
                if observer.connect_protocol_state() != FuzzConnectProtocolState::Invalid {
                    return Err(format!(
                        "connect protocol state left Invalid: {:?}",
                        observer.connect_protocol_state()
                    ));
                }
                if !observer.is_draining() {
                    return Err("invalid SETTINGS did not stop admission".to_owned());
                }
            }
            if saw_goaway && !observer.is_draining() {
                return Err("GOAWAY did not stop admission".to_owned());
            }
            events.extend(batch);
        }
        Ok((
            events,
            observer.connect_protocol_state(),
            observer.is_draining(),
        ))
    }

    pub fn check_observer_chunk_independence(
        data: &[u8],
        max_frame_size: usize,
        splits: &[usize],
    ) -> Result<(Vec<FuzzPeerFrameEvent>, FuzzConnectProtocolState, bool), String> {
        let one_shot = run_observer_chunks([data], max_frame_size)?;
        for chunk_size in [1usize, 3, 7] {
            let fixed = run_observer_chunks(data.chunks(chunk_size), max_frame_size)?;
            if fixed != one_shot {
                return Err(format!(
                    "PeerFrameObserver chunk_size={chunk_size} mismatch: got {fixed:?}, expected {one_shot:?}"
                ));
            }
        }
        let variable = split_slices(data, splits);
        let var_res = run_observer_chunks(variable.iter().copied(), max_frame_size)?;
        if var_res != one_shot {
            return Err(format!(
                "PeerFrameObserver variable splits mismatch: got {var_res:?}, expected {one_shot:?}"
            ));
        }
        Ok(one_shot)
    }
}
