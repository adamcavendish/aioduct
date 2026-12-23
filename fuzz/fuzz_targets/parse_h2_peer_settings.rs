#![no_main]

use aioduct::__fuzz::h2_peer_settings::{
    DEFAULT_MAX_FRAME_SIZE, FuzzConnectProtocolState, FuzzPeerFrameEvent, FuzzPeerFrameObserver,
    FuzzSettingsDetector, MAX_MAX_FRAME_SIZE, check_observer_chunk_independence,
    check_settings_chunk_independence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT_LEN: usize = 4096;
const DATA_FRAME_TYPE: u8 = 0x00;
const PRIORITY_FRAME_TYPE: u8 = 0x02;
const SETTINGS_FRAME_TYPE: u8 = 0x04;
const SETTINGS_ACK_FLAG: u8 = 0x01;
const PING_FRAME_TYPE: u8 = 0x06;
const GOAWAY_FRAME_TYPE: u8 = 0x07;
const UNKNOWN_EXTENSION_FRAME_TYPE: u8 = 0xfe;
const SETTINGS_ENABLE_PUSH: u16 = 0x02;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x08;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    fuzz_raw_wire(data);
    fuzz_structured_streams(data);
});

fn fuzz_raw_wire(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let splits = gen_chunk_sizes(&mut u, data.len());
    let small_limit = u.int_in_range(0usize..=64).unwrap_or(18);

    for limit in [DEFAULT_MAX_FRAME_SIZE, small_limit, MAX_MAX_FRAME_SIZE] {
        let settings_res = check_settings_chunk_independence(data, limit, &splits);
        assert!(
            settings_res.is_ok(),
            "SettingsFrameDetector chunk invariance failed (limit={limit}): {settings_res:?}"
        );

        let observer_res = check_observer_chunk_independence(data, limit, &splits);
        assert!(
            observer_res.is_ok(),
            "PeerFrameObserver chunk invariance failed (limit={limit}): {observer_res:?}"
        );
    }
}

fn fuzz_structured_streams(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let Ok(extra_limit) = u.int_in_range(0usize..=256) else {
        return;
    };
    let receive_limit = DEFAULT_MAX_FRAME_SIZE + extra_limit;

    // 1. Valid initial SETTINGS frame with constrained and extension settings.
    let Ok(valid_count) = u.int_in_range(0usize..=12) else {
        return;
    };
    let mut valid_settings = Vec::with_capacity(valid_count);
    let mut seen_connect_one = false;
    let mut expected_first_state = FuzzConnectProtocolState::Disabled;
    for _ in 0..valid_count {
        let Ok(kind) = u.int_in_range(0u8..=7) else {
            return;
        };
        let pair = match kind {
            0 => (0x01u16, u.arbitrary::<u32>().unwrap_or(4096)),
            1 => (SETTINGS_ENABLE_PUSH, 0),
            2 => (0x03u16, u.arbitrary::<u32>().unwrap_or(100)),
            3 => (
                SETTINGS_INITIAL_WINDOW_SIZE,
                u.int_in_range(0u32..=0x7fff_ffff).unwrap_or(65_535),
            ),
            4 => (
                SETTINGS_MAX_FRAME_SIZE,
                u.int_in_range(16_384u32..=16_777_215).unwrap_or(16_384),
            ),
            5 => (0x06u16, u.arbitrary::<u32>().unwrap_or(8192)),
            6 => {
                let val = if seen_connect_one || u.arbitrary::<bool>().unwrap_or(false) {
                    seen_connect_one = true;
                    expected_first_state = FuzzConnectProtocolState::Enabled;
                    1u32
                } else {
                    expected_first_state = FuzzConnectProtocolState::Disabled;
                    0u32
                };
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, val)
            }
            _ => {
                // Unknown extension setting ID (not in constrained set 0x02, 0x04, 0x05, 0x08).
                let raw_id = u.int_in_range(0x09u16..=u16::MAX).unwrap_or(0x00ff);
                (raw_id, u.arbitrary::<u32>().unwrap_or(0))
            }
        };
        valid_settings.push(pair);
    }

    // Undefined flag bits (anything other than ACK 0x01) and reserved stream-ID MSB must be ignored.
    let extra_flags = u.arbitrary::<u8>().unwrap_or(0) & !SETTINGS_ACK_FLAG;
    let reserved_stream_msb = u.arbitrary::<bool>().unwrap_or(false);
    let valid_frame = encode_settings_frame(&valid_settings, extra_flags, 0, reserved_stream_msb);
    let splits = gen_chunk_sizes(&mut u, valid_frame.len());
    let detected = check_settings_chunk_independence(&valid_frame, receive_limit, &splits)
        .expect("valid SETTINGS chunk invariance");
    assert_eq!(
        detected,
        Some(true),
        "valid initial SETTINGS must confirm: settings={valid_settings:?}"
    );

    // 2. Truncated initial SETTINGS frame must remain undecided (`None`) until final byte arrives.
    if !valid_frame.is_empty() {
        let mut detector = FuzzSettingsDetector::new(receive_limit);
        for &byte in &valid_frame[..valid_frame.len() - 1] {
            assert_eq!(detector.observe(&[byte]), None);
        }
        assert_eq!(
            detector.observe(&valid_frame[valid_frame.len() - 1..]),
            Some(true)
        );
    }

    // 3. Invalid initial SETTINGS variants must always reject (`Some(false)`).
    let invalid_kind = u.int_in_range(0u8..=9).unwrap_or(0);
    let invalid_frame = match invalid_kind {
        0 => encode_settings_frame(&[(SETTINGS_ENABLE_PUSH, 1)], 0, 0, false),
        1 => encode_settings_frame(&[(SETTINGS_INITIAL_WINDOW_SIZE, 0x8000_0000)], 0, 0, false),
        2 => encode_settings_frame(&[(SETTINGS_MAX_FRAME_SIZE, 16_383)], 0, 0, false),
        3 => encode_settings_frame(&[(SETTINGS_MAX_FRAME_SIZE, 16_777_216)], 0, 0, false),
        4 => encode_settings_frame(
            &[(
                SETTINGS_ENABLE_CONNECT_PROTOCOL,
                u.int_in_range(2u32..=u32::MAX).unwrap_or(2),
            )],
            0,
            0,
            false,
        ),
        5 => encode_settings_frame(
            &[
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 0),
            ],
            0,
            0,
            false,
        ),
        6 => encode_settings_frame(&[], SETTINGS_ACK_FLAG, 0, false),
        7 => encode_settings_frame(
            &[],
            0,
            u.int_in_range(1u32..=0x7fff_ffff).unwrap_or(1),
            false,
        ),
        8 => encode_raw_frame(SETTINGS_FRAME_TYPE, 0, 0, &[0u8; 5]),
        _ => {
            let over_len = ((receive_limit / 6) + 1) * 6;
            encode_raw_frame(SETTINGS_FRAME_TYPE, 0, 0, &vec![0u8; over_len])
        }
    };
    let inv_splits = gen_chunk_sizes(&mut u, invalid_frame.len());
    let inv_res = check_settings_chunk_independence(&invalid_frame, receive_limit, &inv_splits)
        .expect("invalid SETTINGS chunk invariance");
    assert_eq!(
        inv_res,
        Some(false),
        "invalid SETTINGS kind {invalid_kind} must be rejected"
    );

    // 4. Multi-frame ClientConnection observer stream with RFC-legal decoy frames,
    //    SETTINGS transitions, and GOAWAY.
    let mut stream = Vec::new();
    let mut expected_events = Vec::new();
    let mut expected_draining = false;

    stream.extend_from_slice(&valid_frame);
    expected_events.push(FuzzPeerFrameEvent::ConnectProtocol(expected_first_state));
    let mut expected_state = expected_first_state;

    // Embed an unknown extension frame (RFC 9113 §4.1) whose payload looks like a
    // GOAWAY + invalid SETTINGS frame (must be ignored without changing state).
    let decoy_goaway = encode_raw_frame(GOAWAY_FRAME_TYPE, 0, 0, &[0u8; 8]);
    let decoy_settings =
        encode_settings_frame(&[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 2)], 0, 0, false);
    let mut decoy_payload = Vec::with_capacity(decoy_goaway.len() + decoy_settings.len());
    decoy_payload.extend_from_slice(&decoy_goaway);
    decoy_payload.extend_from_slice(&decoy_settings);
    stream.extend_from_slice(&encode_raw_frame(
        UNKNOWN_EXTENSION_FRAME_TYPE,
        0,
        0,
        &decoy_payload,
    ));

    // PRIORITY on an idle stream, SETTINGS ACK, and PING must produce no events.
    stream.extend_from_slice(&encode_raw_frame(
        PRIORITY_FRAME_TYPE,
        0,
        1,
        &[0, 0, 0, 0, 16],
    ));
    stream.extend_from_slice(&encode_raw_frame(
        SETTINGS_FRAME_TYPE,
        SETTINGS_ACK_FLAG,
        0,
        &[],
    ));
    stream.extend_from_slice(&encode_raw_frame(
        PING_FRAME_TYPE,
        0,
        0,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ));

    // Optional second SETTINGS transition (enable, keep/revert 0, or invalid value).
    match u.int_in_range(0u8..=3).unwrap_or(0) {
        0 => {}
        1 => {
            stream.extend_from_slice(&encode_settings_frame(
                &[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 1)],
                0,
                0,
                false,
            ));
            if expected_state != FuzzConnectProtocolState::Enabled {
                expected_state = FuzzConnectProtocolState::Enabled;
                expected_events.push(FuzzPeerFrameEvent::ConnectProtocol(expected_state));
            }
        }
        2 => {
            stream.extend_from_slice(&encode_settings_frame(
                &[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 0)],
                0,
                0,
                false,
            ));
            if seen_connect_one {
                expected_state = FuzzConnectProtocolState::Invalid;
                expected_events.push(FuzzPeerFrameEvent::ConnectProtocol(expected_state));
                expected_draining = true;
            }
        }
        _ => {
            stream.extend_from_slice(&encode_settings_frame(
                &[(SETTINGS_ENABLE_CONNECT_PROTOCOL, 2)],
                0,
                0,
                false,
            ));
            expected_state = FuzzConnectProtocolState::Invalid;
            expected_events.push(FuzzPeerFrameEvent::ConnectProtocol(expected_state));
            expected_draining = true;
        }
    }

    // Optional valid connection-level GOAWAY (with optional reserved MSB on stream ID 0).
    if u.arbitrary::<bool>().unwrap_or(true) {
        let max_debug_len = receive_limit.saturating_sub(8).min(16);
        let debug_len = u.int_in_range(0usize..=max_debug_len).unwrap_or(0);
        let goaway_payload = vec![0u8; 8 + debug_len];
        let sid = if u.arbitrary::<bool>().unwrap_or(false) {
            0x8000_0000
        } else {
            0
        };
        stream.extend_from_slice(&encode_raw_frame(
            GOAWAY_FRAME_TYPE,
            0,
            sid,
            &goaway_payload,
        ));
        if !expected_draining {
            expected_events.push(FuzzPeerFrameEvent::GoAway);
            expected_draining = true;
        }
    }

    let stream_splits = gen_chunk_sizes(&mut u, stream.len());
    let (events, state, draining) =
        check_observer_chunk_independence(&stream, receive_limit, &stream_splits)
            .expect("multi-frame observer chunk invariance");
    assert_eq!(events, expected_events, "observer event sequence mismatch");
    assert_eq!(
        state, expected_state,
        "observer connect protocol state mismatch"
    );
    assert_eq!(
        draining, expected_draining,
        "observer draining state mismatch"
    );

    // Verify direct incremental observer state matches helper oracle.
    let mut direct = FuzzPeerFrameObserver::new();
    let direct_events = direct.observe(&stream, receive_limit);
    assert_eq!(direct_events, expected_events);
    assert_eq!(direct.connect_protocol_state(), expected_state);
    assert_eq!(direct.is_draining(), expected_draining);

    // 5. Protocol-violating frames after a valid initial SETTINGS must terminate admission
    //    without emitting a spurious GoAway event.
    for bad_frame in [
        encode_raw_frame(DATA_FRAME_TYPE, 0, 1, &decoy_payload),
        encode_raw_frame(GOAWAY_FRAME_TYPE, 0, 1, &[0u8; 8]),
        encode_raw_frame(GOAWAY_FRAME_TYPE, 0, 0, &[0u8; 7]),
    ] {
        let mut bad_stream = Vec::with_capacity(valid_frame.len() + bad_frame.len());
        bad_stream.extend_from_slice(&valid_frame);
        bad_stream.extend_from_slice(&bad_frame);
        let bad_splits = gen_chunk_sizes(&mut u, bad_stream.len());
        let (bad_events, bad_state, bad_draining) =
            check_observer_chunk_independence(&bad_stream, receive_limit, &bad_splits)
                .expect("malformed post-preface frame chunk invariance");
        assert_eq!(
            bad_events,
            vec![FuzzPeerFrameEvent::ConnectProtocol(expected_first_state)],
            "malformed frame must not emit spurious GoAway or extra ConnectProtocol events"
        );
        assert_eq!(bad_state, expected_first_state);
        assert!(
            bad_draining,
            "protocol-violating post-preface frame must stop admission"
        );
    }
}

fn encode_settings_frame(
    settings: &[(u16, u32)],
    flags: u8,
    stream_id: u32,
    reserved_msb: bool,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(settings.len() * 6);
    for &(id, value) in settings {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    let sid = if reserved_msb {
        stream_id | 0x8000_0000
    } else {
        stream_id
    };
    encode_raw_frame(SETTINGS_FRAME_TYPE, flags, sid, &payload)
}

fn encode_raw_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(9 + len);
    frame.push(((len >> 16) & 0xff) as u8);
    frame.push(((len >> 8) & 0xff) as u8);
    frame.push((len & 0xff) as u8);
    frame.push(frame_type);
    frame.push(flags);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn gen_chunk_sizes(u: &mut Unstructured<'_>, total_len: usize) -> Vec<usize> {
    let mut splits = Vec::new();
    let mut remaining = total_len;
    while remaining > 0 {
        let max_step = remaining.min(19);
        // Occasionally include a 0-byte chunk to test empty-read invariance.
        let step = u.int_in_range(0usize..=max_step).unwrap_or(remaining);
        splits.push(step);
        if step == 0 && splits.len() > total_len.saturating_add(4) {
            break;
        }
        remaining -= step;
    }
    splits
}
