#![no_main]

use aioduct::__fuzz::dns_driver_pool::{
    FuzzFramedMuxOp, FuzzIdleOp, run_framed_mux_sequence, run_sync_and_idle_pool_invariants,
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
    let mode = u.int_in_range(0..=2).unwrap_or(0);

    if mode == 0 || mode == 2 {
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

    if mode == 1 || mode == 2 {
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
