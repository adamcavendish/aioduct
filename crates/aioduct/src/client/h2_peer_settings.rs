//! Policy controls for server HTTP/2 `SETTINGS` preface confirmation
//! (RFC 9113 §3.4 and RFC 8441 §3).
//!
//! Frame parsing and settings validation are handled directly inside
//! [`crate::h2_proto::client::ClientConnection`]; this module carries the
//! handshake requirement policy and exposes the fuzz harness facade backed by
//! that single authoritative state machine.

use std::time::Duration;

pub(crate) const CONFIRMATION_TIMEOUT: Duration = Duration::from_millis(200);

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

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::time::Instant;

    use crate::h2_proto::client::{ClientConnection, ClientEvent, PrefaceState};
    use crate::h2_proto::settings::{LocalSettings, PeerConnectProtocolState};
    use crate::http2::Http2Config;

    pub const DEFAULT_MAX_FRAME_SIZE: usize = Http2Config::DEFAULT_MAX_FRAME_SIZE;
    pub const MAX_MAX_FRAME_SIZE: usize = Http2Config::MAX_MAX_FRAME_SIZE as usize;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzPeerFrameEvent {
        ConnectProtocol(FuzzConnectProtocolState),
        GoAway,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzConnectProtocolState {
        Pending,
        Disabled,
        Enabled,
        Invalid,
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

    fn settings_for_max_frame(max_frame_size: usize) -> LocalSettings {
        let clamped = (max_frame_size as u32).clamp(
            Http2Config::MIN_MAX_FRAME_SIZE,
            Http2Config::MAX_MAX_FRAME_SIZE,
        );
        let cfg = Http2Config::new().max_frame_size(clamped);
        LocalSettings::from_config(Some(&cfg))
    }

    pub struct FuzzSettingsDetector {
        conn: ClientConnection,
        now: Instant,
    }

    impl FuzzSettingsDetector {
        pub fn new(receive_max_frame_size: usize) -> Self {
            let now = Instant::now();
            Self {
                conn: ClientConnection::new(settings_for_max_frame(receive_max_frame_size), now),
                now,
            }
        }

        pub fn observe(&mut self, bytes: &[u8]) -> Option<bool> {
            self.conn.feed_bytes(bytes, self.now);
            while self.conn.poll_event().is_some() {}
            match self.conn.preface_state() {
                PrefaceState::Pending => None,
                PrefaceState::Valid { .. } => Some(true),
                PrefaceState::Invalid { .. } => Some(false),
            }
        }
    }

    pub struct FuzzPeerFrameObserver {
        conn: Option<ClientConnection>,
        now: Instant,
    }

    impl FuzzPeerFrameObserver {
        pub fn new() -> Self {
            Self {
                conn: None,
                now: Instant::now(),
            }
        }

        pub fn observe(&mut self, bytes: &[u8], max_frame_size: usize) -> Vec<FuzzPeerFrameEvent> {
            let now = self.now;
            let conn = self.conn.get_or_insert_with(|| {
                ClientConnection::new(settings_for_max_frame(max_frame_size), now)
            });
            conn.feed_bytes(bytes, now);
            let mut events = Vec::new();
            while let Some(ev) = conn.poll_event() {
                match ev {
                    ClientEvent::ConnectProtocolChanged(state) => {
                        events.push(FuzzPeerFrameEvent::ConnectProtocol(state.into()));
                    }
                    ClientEvent::RemoteGoAway { .. } => {
                        events.push(FuzzPeerFrameEvent::GoAway);
                    }
                    _ => {}
                }
            }
            events
        }

        pub fn connect_protocol_state(&self) -> FuzzConnectProtocolState {
            self.conn
                .as_ref()
                .map_or(
                    PeerConnectProtocolState::Pending,
                    ClientConnection::connect_protocol_state,
                )
                .into()
        }

        pub fn is_draining(&self) -> bool {
            self.conn
                .as_ref()
                .is_some_and(|conn| !conn.is_accepting_streams())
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
        let mut detector = FuzzSettingsDetector::new(receive_max_frame_size);
        let mut decided = None;
        for chunk in chunks {
            let outcome = detector.observe(chunk);
            if let Some(prev) = decided {
                if outcome != Some(prev) {
                    return Err(format!(
                        "ClientConnection preface decision changed from Some({prev}) to {outcome:?}"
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
                    "chunk_size={chunk_size} mismatch: got {fixed_stop:?}, expected {one_shot:?}"
                ));
            }
            let fixed_cont =
                run_detector_chunks(data.chunks(chunk_size), receive_max_frame_size, false)?;
            if fixed_cont != one_shot {
                return Err(format!(
                    "continue chunk_size={chunk_size} mismatch: got {fixed_cont:?}, expected {one_shot:?}"
                ));
            }
        }

        let variable = split_slices(data, splits);
        let var_stop = run_detector_chunks(variable.iter().copied(), receive_max_frame_size, true)?;
        if var_stop != one_shot {
            return Err(format!(
                "variable splits mismatch: got {var_stop:?}, expected {one_shot:?}"
            ));
        }
        let var_cont =
            run_detector_chunks(variable.iter().copied(), receive_max_frame_size, false)?;
        if var_cont != one_shot {
            return Err(format!(
                "variable continue mismatch: got {var_cont:?}, expected {one_shot:?}"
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
                    FuzzPeerFrameEvent::ConnectProtocol(FuzzConnectProtocolState::Invalid) => {
                        saw_invalid = true;
                    }
                    FuzzPeerFrameEvent::GoAway => {
                        saw_goaway = true;
                    }
                    FuzzPeerFrameEvent::ConnectProtocol(_) => {}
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
                    "observer chunk_size={chunk_size} mismatch: got {fixed:?}, expected {one_shot:?}"
                ));
            }
        }
        let variable = split_slices(data, splits);
        let var_res = run_observer_chunks(variable.iter().copied(), max_frame_size)?;
        if var_res != one_shot {
            return Err(format!(
                "observer variable splits mismatch: got {var_res:?}, expected {one_shot:?}"
            ));
        }
        Ok(one_shot)
    }
}
