#![no_main]

mod pool_conn;

use aioduct::__fuzz::dns_driver_pool::{
    FuzzFramedMuxOp, FuzzIdleOp, run_framed_mux_sequence, run_sync_and_idle_pool_invariants,
};
use aioduct::__fuzz::dns_framed_proto::{FuzzFramedMachineOp, run_framed_dns_machine_sequence};
use aioduct::__fuzz::dns_pool_proto::{
    FuzzDohPoolOp, FuzzIdlePoolOp, FuzzMuxPoolOp, FuzzPolicyOp, check_attempt_policies,
    run_doh_pool_bucket_sequence, run_idle_pool_bucket_sequence, run_mux_pool_bucket_sequence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const TXIDS: &[u16] = &[0x0000, 0x0001, 0x1234, 0x5678, 0xabcd, 0xffff];

fn pick_txid(u: &mut Unstructured<'_>) -> u16 {
    if u.int_in_range(0..=3).unwrap_or(0) == 0 {
        u.arbitrary().unwrap_or(0x1234)
    } else {
        TXIDS[u.int_in_range(0..=(TXIDS.len() - 1)).unwrap_or(0)]
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=5).unwrap_or(0);

    if mode == 0 || mode == 4 {
        let idle_timeout_ms = u.int_in_range(0..=10_000).unwrap_or(500);
        let max_in_flight = u.int_in_range(1..=6).unwrap_or(2);
        let op_count = u.int_in_range(1..=48).unwrap_or(8);
        let mut machine_ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            let op = match u.int_in_range(0..=14).unwrap_or(0) {
                0 | 1 => {
                    let payload_len = if u.int_in_range(0..=15).unwrap_or(1) == 0 {
                        u.int_in_range(4_096..=65_533).unwrap_or(4_096)
                    } else {
                        u.int_in_range(0..=31).unwrap_or(10)
                    };
                    FuzzFramedMachineOp::EnqueueValid {
                        txid: pick_txid(&mut u),
                        payload_len,
                        reuse: u.arbitrary().unwrap_or(true),
                    }
                }
                2 => {
                    let len = u.int_in_range(0..=40).unwrap_or(0);
                    let mut raw = vec![0u8; len];
                    let _ = u.fill_buffer(&mut raw);
                    FuzzFramedMachineOp::EnqueueRaw {
                        raw,
                        reuse: u.arbitrary().unwrap_or(true),
                    }
                }
                3 => FuzzFramedMachineOp::AdmitNext,
                4 => FuzzFramedMachineOp::AdmitAll,
                5 => FuzzFramedMachineOp::Cancel {
                    idx: u.arbitrary().unwrap_or(0),
                },
                6 => {
                    let max_bytes = if u.int_in_range(0..=7).unwrap_or(1) == 0 {
                        u.int_in_range(512..=u16::MAX).unwrap_or(4_096)
                    } else {
                        u.int_in_range(1..=64).unwrap_or(8)
                    };
                    FuzzFramedMachineOp::WriteStep {
                        max_bytes,
                        write_zero: u.int_in_range(0..=11).unwrap_or(1) == 0,
                    }
                }
                7 => FuzzFramedMachineOp::Flush,
                8 => FuzzFramedMachineOp::WriteError {
                    kind: u.arbitrary().unwrap_or(0),
                },
                9 | 10 => {
                    let (extra_len, chunk_size) = if u.int_in_range(0..=15).unwrap_or(1) == 0 {
                        (
                            u.int_in_range(4_096..=65_533).unwrap_or(4_096),
                            u.int_in_range(256..=8_192).unwrap_or(1_024),
                        )
                    } else {
                        (
                            u.int_in_range(0..=24).unwrap_or(4),
                            u.int_in_range(1..=32).unwrap_or(7),
                        )
                    };
                    FuzzFramedMachineOp::ReadValidReply {
                        txid: pick_txid(&mut u),
                        extra_len,
                        chunk_size,
                    }
                }
                11 => {
                    let len = u.int_in_range(0..=48).unwrap_or(0);
                    let mut bytes = vec![0u8; len];
                    let _ = u.fill_buffer(&mut bytes);
                    FuzzFramedMachineOp::ReadRaw {
                        bytes,
                        chunk_size: u.int_in_range(1..=32).unwrap_or(5),
                    }
                }
                12 => {
                    if u.arbitrary().unwrap_or(false) {
                        FuzzFramedMachineOp::ReadEof
                    } else {
                        FuzzFramedMachineOp::ReadError {
                            kind: u.arbitrary().unwrap_or(0),
                        }
                    }
                }
                13 => FuzzFramedMachineOp::AdvanceTime {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                    check_timeout: u.arbitrary().unwrap_or(true),
                },
                _ => {
                    if u.arbitrary().unwrap_or(false) {
                        FuzzFramedMachineOp::SaturateClock
                    } else {
                        FuzzFramedMachineOp::Shutdown
                    }
                }
            };
            machine_ops.push(op);
        }
        let res = run_framed_dns_machine_sequence(idle_timeout_ms, max_in_flight, &machine_ops);
        assert!(res.is_ok(), "FramedDnsMachine invariant failed: {res:?}");
    }

    if mode == 1 || mode == 4 {
        let mux_cap = u.int_in_range(0..=5).unwrap_or(2);
        let mux_count = u.int_in_range(1..=48).unwrap_or(8);
        let mut mux_ops = Vec::with_capacity(mux_count);
        for _ in 0..mux_count {
            let op = match u.int_in_range(0..=5).unwrap_or(0) {
                0 => FuzzMuxPoolOp::Acquire {
                    key: u.arbitrary().unwrap_or(0),
                },
                1 => FuzzMuxPoolOp::Install {
                    key: u.arbitrary().unwrap_or(0),
                    usable: u.arbitrary().unwrap_or(true),
                },
                2 => FuzzMuxPoolOp::SetConnUsable {
                    conn_idx: u.arbitrary().unwrap_or(0),
                    usable: u.arbitrary().unwrap_or(false),
                },
                3 => FuzzMuxPoolOp::EvictConn {
                    key: u.arbitrary().unwrap_or(0),
                    match_current: u.arbitrary().unwrap_or(true),
                },
                4 => FuzzMuxPoolOp::ClearDial {
                    key: u.arbitrary().unwrap_or(0),
                    match_current: u.arbitrary().unwrap_or(true),
                },
                _ => FuzzMuxPoolOp::SaturateTouchSeq,
            };
            mux_ops.push(op);
        }
        let res = run_mux_pool_bucket_sequence(mux_cap, &mux_ops);
        assert!(res.is_ok(), "MuxPoolBucket invariant failed: {res:?}");

        let doh_cap = u.int_in_range(0..=4).unwrap_or(2);
        let doh_idle_cap = u.int_in_range(0..=3).unwrap_or(2);
        let doh_timeout_ms = u.int_in_range(0..=10_000).unwrap_or(500);
        let doh_count = u.int_in_range(1..=48).unwrap_or(8);
        let mut doh_ops = Vec::with_capacity(doh_count);
        for _ in 0..doh_count {
            let op = match u.int_in_range(0..=9).unwrap_or(0) {
                0 => FuzzDohPoolOp::Acquire {
                    key: u.arbitrary().unwrap_or(0),
                    bypass_dial: u.arbitrary().unwrap_or(false),
                    dial_fresh_h1: u.arbitrary().unwrap_or(false),
                    h2_has_capacity: u.arbitrary().unwrap_or(true),
                },
                1 => FuzzDohPoolOp::InstallH2 {
                    key: u.arbitrary().unwrap_or(0),
                    usable: u.arbitrary().unwrap_or(true),
                },
                2 => FuzzDohPoolOp::SetH2Usable {
                    conn_idx: u.arbitrary().unwrap_or(0),
                    usable: u.arbitrary().unwrap_or(false),
                },
                3 => FuzzDohPoolOp::ParkIdleH1 {
                    key: u.arbitrary().unwrap_or(0),
                },
                4 => FuzzDohPoolOp::EvictH2 {
                    key: u.arbitrary().unwrap_or(0),
                    match_current: u.arbitrary().unwrap_or(true),
                },
                5 => FuzzDohPoolOp::ClearDial {
                    key: u.arbitrary().unwrap_or(0),
                    match_current: u.arbitrary().unwrap_or(true),
                },
                6 => FuzzDohPoolOp::AdvanceTime {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                },
                7 => FuzzDohPoolOp::RewindTime {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                },
                8 => FuzzDohPoolOp::SaturateClock,
                _ => FuzzDohPoolOp::SaturateTouchSeq,
            };
            doh_ops.push(op);
        }
        let res = run_doh_pool_bucket_sequence(doh_cap, doh_idle_cap, doh_timeout_ms, &doh_ops);
        assert!(res.is_ok(), "DohPoolBucket invariant failed: {res:?}");

        let idle_cap = u.int_in_range(0..=4).unwrap_or(2);
        let idle_per_key = u.int_in_range(0..=3).unwrap_or(2);
        let idle_timeout_ms = u.int_in_range(0..=10_000).unwrap_or(500);
        let idle_count = u.int_in_range(1..=48).unwrap_or(8);
        let mut idle_pool_ops = Vec::with_capacity(idle_count);
        for _ in 0..idle_count {
            let op = match u.int_in_range(0..=6).unwrap_or(0) {
                0 => FuzzIdlePoolOp::Push {
                    key: u.arbitrary().unwrap_or(0),
                },
                1 => FuzzIdlePoolOp::PopFresh {
                    key: u.arbitrary().unwrap_or(0),
                },
                2 => FuzzIdlePoolOp::PopUsable {
                    key: u.arbitrary().unwrap_or(0),
                    reject_even: u.arbitrary().unwrap_or(false),
                },
                3 => FuzzIdlePoolOp::AdvanceTime {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                },
                4 => FuzzIdlePoolOp::RewindTime {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                },
                5 => FuzzIdlePoolOp::SaturateClock,
                _ => FuzzIdlePoolOp::SaturateTouchSeq,
            };
            idle_pool_ops.push(op);
        }
        let res =
            run_idle_pool_bucket_sequence(idle_cap, idle_per_key, idle_timeout_ms, &idle_pool_ops);
        assert!(res.is_ok(), "IdlePoolBucket invariant failed: {res:?}");

        let pol_count = u.int_in_range(1..=32).unwrap_or(8);
        let mut pol_ops = Vec::with_capacity(pol_count);
        for _ in 0..pol_count {
            let op = match u.int_in_range(0..=7).unwrap_or(0) {
                0 => FuzzPolicyOp::FramedFailure {
                    retryable: u.arbitrary().unwrap_or(true),
                },
                1 => FuzzPolicyOp::DoqFailure {
                    retryable: u.arbitrary().unwrap_or(true),
                    still_usable: u.arbitrary().unwrap_or(true),
                },
                2 => FuzzPolicyOp::Doh3Failure {
                    retryable: u.arbitrary().unwrap_or(true),
                    still_usable: u.arbitrary().unwrap_or(true),
                },
                3 => FuzzPolicyOp::DohNegotiatedHttp1,
                4 => FuzzPolicyOp::DohH2Failure {
                    retryable: u.arbitrary().unwrap_or(true),
                    evict: u.arbitrary().unwrap_or(false),
                },
                5 => FuzzPolicyOp::DohReusedH1Failure {
                    retryable: u.arbitrary().unwrap_or(true),
                },
                6 => FuzzPolicyOp::InlineFramedFailure {
                    reused: u.arbitrary().unwrap_or(true),
                    error_kind: u.arbitrary().unwrap_or(0),
                },
                _ => FuzzPolicyOp::InlineDohFailure {
                    retryable: u.arbitrary().unwrap_or(true),
                },
            };
            pol_ops.push(op);
        }
        let res = check_attempt_policies(&pol_ops);
        assert!(res.is_ok(), "attempt policy invariant failed: {res:?}");
    }

    if mode == 5 || mode == 4 {
        pool_conn::fuzz_pool_conn_proto(&mut u);
    }

    if mode == 2 || mode == 4 {
        let idle_timeout_ms = u.int_in_range(1..=10_000).unwrap_or(500);
        let max_in_flight = u.int_in_range(1..=6).unwrap_or(2);
        let read_chunk = u.int_in_range(1..=32).unwrap_or(8);
        let write_chunk = u.int_in_range(1..=32).unwrap_or(8);

        let op_count = u.int_in_range(1..=48).unwrap_or(8);
        let mut ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            let op = match u.int_in_range(0..=11).unwrap_or(0) {
                0 | 1 => FuzzFramedMuxOp::SendQuery {
                    txid: pick_txid(&mut u),
                    reuse: u.arbitrary().unwrap_or(true),
                    short_malformed: u.int_in_range(0..=7).unwrap_or(1) == 0,
                },
                2 | 3 => FuzzFramedMuxOp::PollDriver,
                4 => FuzzFramedMuxOp::PollQuery {
                    idx: u.arbitrary().unwrap_or(0),
                },
                5 => FuzzFramedMuxOp::CancelQuery {
                    idx: u.arbitrary().unwrap_or(0),
                },
                6 | 7 => FuzzFramedMuxOp::PushValidReply {
                    txid: pick_txid(&mut u),
                    extra_len: u.int_in_range(0..=24).unwrap_or(4),
                },
                8 => {
                    let len = u.int_in_range(0..=48).unwrap_or(0);
                    let mut raw = vec![0u8; len];
                    let _ = u.fill_buffer(&mut raw);
                    FuzzFramedMuxOp::PushRawServerBytes(raw)
                }
                9 => FuzzFramedMuxOp::InjectFault(u.arbitrary().unwrap_or(0)),
                10 => FuzzFramedMuxOp::AdvanceClock {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                },
                _ => {
                    if u.arbitrary().unwrap_or(false) {
                        FuzzFramedMuxOp::TriggerShutdown
                    } else {
                        FuzzFramedMuxOp::CloseServer
                    }
                }
            };
            ops.push(op);
        }

        run_framed_mux_sequence(
            idle_timeout_ms,
            max_in_flight,
            read_chunk,
            write_chunk,
            &ops,
        );
    }

    if mode == 3 || mode == 4 {
        let max_idle_per_key = u.int_in_range(0..=4).unwrap_or(2);
        let max_buckets = u.int_in_range(1..=4).unwrap_or(2);
        let idle_timeout_ms = u.int_in_range(1..=10_000).unwrap_or(500);
        let drop_leader = u.arbitrary().unwrap_or(false);
        let op_count = u.int_in_range(1..=32).unwrap_or(6);
        let mut idle_ops = Vec::with_capacity(op_count);
        for _ in 0..op_count {
            let op = match u.int_in_range(0..=2).unwrap_or(0) {
                0 => FuzzIdleOp::Push {
                    key: u.arbitrary().unwrap_or(0),
                    conn: u.arbitrary().unwrap_or(1),
                },
                1 => FuzzIdleOp::Pop {
                    key: u.arbitrary().unwrap_or(0),
                },
                _ => FuzzIdleOp::Advance {
                    ms: u.int_in_range(0..=15_000).unwrap_or(100),
                },
            };
            idle_ops.push(op);
        }
        let tail_len = u.int_in_range(0..=16).unwrap_or(0);
        let mut raw_reply = vec![0u8; tail_len];
        let _ = u.fill_buffer(&mut raw_reply);
        run_sync_and_idle_pool_invariants(
            max_idle_per_key,
            max_buckets,
            idle_timeout_ms,
            &idle_ops,
            drop_leader,
            &raw_reply,
        );
    }
});
