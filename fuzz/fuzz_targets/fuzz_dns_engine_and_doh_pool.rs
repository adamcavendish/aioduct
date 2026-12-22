#![no_main]

use aioduct::__fuzz::dns_engine_and_doh_pool::{
    FuzzDnsReplyMode, FuzzDnsServerSpec, FuzzEngineScenario, FuzzH1ReplyKind, FuzzH2PoolOp,
    run_doh_h1_sequence, run_doh_inline_h2_sequence, run_doh_pooled_h2_sequence,
    run_engine_scenario,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fn pick_reply_mode(u: &mut Unstructured<'_>) -> FuzzDnsReplyMode {
    match u.int_in_range(0..=15).unwrap_or(0) {
        0 | 1 => FuzzDnsReplyMode::ValidAnswer {
            ttl: u.int_in_range(0..=600).unwrap_or(60),
            last_octet: u.arbitrary().unwrap_or(1),
        },
        2 => FuzzDnsReplyMode::CnameChain {
            hops: u.int_in_range(1..=10).unwrap_or(2),
            loop_back: u.int_in_range(0..=3).unwrap_or(0) == 0,
            last_octet: u.arbitrary().unwrap_or(2),
        },
        3 => FuzzDnsReplyMode::Truncated,
        4 => FuzzDnsReplyMode::NxDomain {
            with_soa: u.arbitrary().unwrap_or(true),
        },
        5 => FuzzDnsReplyMode::ServFail,
        6 => FuzzDnsReplyMode::FormErr,
        7 => FuzzDnsReplyMode::Refused,
        8 => FuzzDnsReplyMode::MismatchTxid,
        9 => FuzzDnsReplyMode::MismatchCase,
        10 => FuzzDnsReplyMode::MismatchQtype,
        11 => {
            let len = u.int_in_range(0..=64).unwrap_or(8);
            let mut raw = vec![0u8; len];
            let _ = u.fill_buffer(&mut raw);
            FuzzDnsReplyMode::RawBytes(raw)
        }
        12 => FuzzDnsReplyMode::SpoofBurstThenAnswer {
            count: u.int_in_range(1..=22).unwrap_or(18),
            last_octet: u.arbitrary().unwrap_or(3),
        },
        13 => FuzzDnsReplyMode::InterruptedThenAnswer {
            count: u.int_in_range(1..=18).unwrap_or(4),
            last_octet: u.arbitrary().unwrap_or(4),
        },
        14 => FuzzDnsReplyMode::ShortSend,
        _ => match u.int_in_range(0..=1).unwrap_or(0) {
            0 => FuzzDnsReplyMode::ConnectRefused,
            _ => FuzzDnsReplyMode::Timeout,
        },
    }
}

fn pick_h1_reply(u: &mut Unstructured<'_>) -> FuzzH1ReplyKind {
    match u.int_in_range(0..=10).unwrap_or(0) {
        0 | 1 => FuzzH1ReplyKind::OkKeepAlive {
            body_len: u.int_in_range(1..=128).unwrap_or(24),
            age: if u.arbitrary().unwrap_or(false) {
                Some(u.int_in_range(0..=600).unwrap_or(10))
            } else {
                None
            },
        },
        2 => FuzzH1ReplyKind::OkConnectionClose {
            body_len: u.int_in_range(1..=64).unwrap_or(16),
        },
        3 => FuzzH1ReplyKind::BadStatus {
            status: u.int_in_range(201..=599).unwrap_or(503),
        },
        4 => FuzzH1ReplyKind::WrongContentType,
        5 => FuzzH1ReplyKind::MissingContentType,
        6 => FuzzH1ReplyKind::UnsupportedEncoding,
        7 => FuzzH1ReplyKind::OversizedHeaders,
        8 => FuzzH1ReplyKind::OversizedBody,
        9 => FuzzH1ReplyKind::EmptyBody,
        _ => {
            if u.arbitrary().unwrap_or(true) {
                FuzzH1ReplyKind::MidBodyEof
            } else {
                let len = u.int_in_range(0..=64).unwrap_or(16);
                let mut raw = vec![0u8; len];
                let _ = u.fill_buffer(&mut raw);
                FuzzH1ReplyKind::RawBytes(raw)
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let track = u.int_in_range(0..=3).unwrap_or(0);

    match track {
        0 => {
            // Track A: dns::driver::engine over virtual-clock in-memory DnsTransport.
            let server_count = u.int_in_range(1..=4).unwrap_or(2);
            let mut servers = Vec::with_capacity(server_count);
            for _ in 0..server_count {
                servers.push(FuzzDnsServerSpec {
                    is_tcp: u.int_in_range(0..=3).unwrap_or(0) == 0,
                    invalid_target: u.int_in_range(0..=7).unwrap_or(1) == 0,
                    udp_mode: pick_reply_mode(&mut u),
                    tcp_mode: pick_reply_mode(&mut u),
                });
            }
            let family_sel = u.arbitrary().unwrap_or(0);
            let port = u.int_in_range(1..=65_535).unwrap_or(443);
            let timeout_ms = u.int_in_range(10..=500).unwrap_or(50);
            let overall_deadline_ms = if u.arbitrary().unwrap_or(true) {
                Some(u.int_in_range(0..=1_500).unwrap_or(200))
            } else {
                None
            };
            let attempts = u.int_in_range(1..=3).unwrap_or(1);
            let enable_cache = u.arbitrary().unwrap_or(false);
            let drive_stream = u.arbitrary().unwrap_or(false);
            let drop_stream_after_polls = if drive_stream && u.arbitrary().unwrap_or(false) {
                Some(u.int_in_range(0..=8).unwrap_or(1))
            } else {
                None
            };
            run_engine_scenario(&FuzzEngineScenario {
                servers,
                family_sel,
                port,
                timeout_ms,
                overall_deadline_ms,
                attempts,
                enable_cache,
                drive_stream,
                drop_stream_after_polls,
            });
        }
        1 => {
            // Track B.1: DoH HTTP/1.1 keep-alive pool sequence.
            let read_chunk = u.int_in_range(1..=64).unwrap_or(16);
            let write_chunk = u.int_in_range(1..=64).unwrap_or(16);
            let count = u.int_in_range(1..=6).unwrap_or(3);
            let mut replies = Vec::with_capacity(count);
            for _ in 0..count {
                replies.push(pick_h1_reply(&mut u));
            }
            let drop_early_at = if u.int_in_range(0..=5).unwrap_or(1) == 0 {
                Some(u.int_in_range(0..=6).unwrap_or(1))
            } else {
                None
            };
            let inject_fault = if u.int_in_range(0..=3).unwrap_or(1) == 0 {
                Some(u.arbitrary().unwrap_or(0))
            } else {
                None
            };
            run_doh_h1_sequence(
                read_chunk,
                write_chunk,
                &replies,
                drop_early_at,
                inject_fault,
            );
        }
        2 => {
            // Track B.2: Inline DoH HTTP/2 (drop safety + 65,535 B cap + GOAWAY).
            let read_chunk = u.int_in_range(1..=128).unwrap_or(32);
            let write_chunk = u.int_in_range(1..=128).unwrap_or(32);
            let body_len = match u.int_in_range(0..=3).unwrap_or(0) {
                0 => u.int_in_range(0..=256).unwrap_or(32),
                1 => 65_535,
                2 => 65_536,
                _ => u.int_in_range(1..=4_096).unwrap_or(128),
            };
            let data_chunk_size = u.int_in_range(1..=16_384).unwrap_or(1024);
            let send_bad_status = u.int_in_range(0..=4).unwrap_or(1) == 0;
            let send_goaway_after = u.arbitrary().unwrap_or(false);
            let drop_early_at = if u.int_in_range(0..=4).unwrap_or(1) == 0 {
                Some(u.int_in_range(0..=8).unwrap_or(2))
            } else {
                None
            };
            run_doh_inline_h2_sequence(
                read_chunk,
                write_chunk,
                body_len,
                data_chunk_size,
                send_bad_status,
                send_goaway_after,
                drop_early_at,
            );
        }
        _ => {
            // Track B.3: Multiplexed pooled DoH HTTP/2 driver sequence.
            let idle_timeout_ms = u.int_in_range(10..=5_000).unwrap_or(500);
            let read_chunk = u.int_in_range(1..=256).unwrap_or(64);
            let write_chunk = u.int_in_range(1..=256).unwrap_or(64);
            let op_count = u.int_in_range(1..=40).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                let op = match u.int_in_range(0..=15).unwrap_or(0) {
                    0 | 1 => FuzzH2PoolOp::OpenStream {
                        txid: u.arbitrary().unwrap_or(0x1234),
                        reuse: u.arbitrary().unwrap_or(true),
                    },
                    2 | 3 => FuzzH2PoolOp::PollDriver,
                    4 => FuzzH2PoolOp::PollStream {
                        idx: u.arbitrary().unwrap_or(0),
                    },
                    5 => FuzzH2PoolOp::CancelStream {
                        idx: u.arbitrary().unwrap_or(0),
                    },
                    6 | 7 => FuzzH2PoolOp::ReplyValid {
                        body_len: u.int_in_range(1..=256).unwrap_or(32),
                        age: if u.arbitrary().unwrap_or(false) {
                            Some(u.int_in_range(0..=300).unwrap_or(5))
                        } else {
                            None
                        },
                        chunk_size: u.int_in_range(1..=128).unwrap_or(32),
                    },
                    8 => FuzzH2PoolOp::ReplyBadStatus {
                        status: u.int_in_range(201..=599).unwrap_or(503),
                    },
                    9 => FuzzH2PoolOp::ReplyBadContentType,
                    10 => FuzzH2PoolOp::ReplyUnsupportedEncoding,
                    11 => FuzzH2PoolOp::ReplyOversizedBody,
                    12 => FuzzH2PoolOp::RstStream {
                        error_code: u.int_in_range(0..=13).unwrap_or(8),
                    },
                    13 => FuzzH2PoolOp::GoAway {
                        error_code: u.int_in_range(0..=13).unwrap_or(0),
                    },
                    14 => match u.int_in_range(0..=2).unwrap_or(0) {
                        0 => {
                            let len = u.int_in_range(0..=48).unwrap_or(8);
                            let mut raw = vec![0u8; len];
                            let _ = u.fill_buffer(&mut raw);
                            FuzzH2PoolOp::PushRawBytes(raw)
                        }
                        1 => FuzzH2PoolOp::InjectFault(u.arbitrary().unwrap_or(0)),
                        _ => FuzzH2PoolOp::AdvanceClock {
                            ms: u.int_in_range(0..=10_000).unwrap_or(500),
                        },
                    },
                    _ => {
                        if u.arbitrary().unwrap_or(false) {
                            FuzzH2PoolOp::TriggerShutdown
                        } else {
                            FuzzH2PoolOp::CloseServer
                        }
                    }
                };
                ops.push(op);
            }
            run_doh_pooled_h2_sequence(idle_timeout_ms, read_chunk, write_chunk, &ops);
        }
    }
});
