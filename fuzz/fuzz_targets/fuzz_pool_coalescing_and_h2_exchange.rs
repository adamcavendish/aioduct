#![no_main]

use aioduct::__fuzz::pool_coalescing::{
    FuzzCoalescingOp, FuzzRejectionOp, check_san_and_wildcard_invariants,
    run_coalescing_pool_sequence, run_rejections_sequence,
};
use aioduct::__fuzz::pool_h2_exchange::{
    FuzzExchangeConfig, FuzzExchangeOp, run_exchange_sequence,
};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fn next_rejection_op(u: &mut Unstructured<'_>) -> FuzzRejectionOp {
    match u.int_in_range(0..=3).unwrap_or(0) {
        0 => FuzzRejectionOp::Insert {
            conn_idx: u.arbitrary().unwrap_or(0),
            host_idx: u.arbitrary().unwrap_or(0),
        },
        1 => FuzzRejectionOp::Contains {
            conn_idx: u.arbitrary().unwrap_or(0),
            host_idx: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzRejectionOp::InsertBurst {
            conn_idx: u.arbitrary().unwrap_or(0),
            start_host: u.arbitrary().unwrap_or(0),
            count: u.arbitrary().unwrap_or(16),
        },
        _ => FuzzRejectionOp::ForTest {
            host_idx: u.arbitrary().unwrap_or(0),
        },
    }
}

fn next_coalescing_op(u: &mut Unstructured<'_>) -> FuzzCoalescingOp {
    match u.int_in_range(0..=8).unwrap_or(0) {
        0 => FuzzCoalescingOp::CheckinH2 {
            owner_idx: u.arbitrary().unwrap_or(0),
            addr_idx: u.arbitrary().unwrap_or(0),
            san_mask: u.arbitrary().unwrap_or(0xFF),
            proxied: u.arbitrary().unwrap_or(false),
            forced_addr: u.arbitrary().unwrap_or(false),
            with_member: u.arbitrary().unwrap_or(false),
            http_scheme: u.arbitrary().unwrap_or(false),
        },
        1 => FuzzCoalescingOp::CheckinH1 {
            owner_idx: u.arbitrary().unwrap_or(0),
            addr_idx: u.arbitrary().unwrap_or(0),
            san_mask: u.arbitrary().unwrap_or(0xFF),
        },
        2 => FuzzCoalescingOp::CheckoutCoalesced {
            target_idx: u.arbitrary().unwrap_or(0),
            addr_idx: u.arbitrary().unwrap_or(0),
            proxied: u.arbitrary().unwrap_or(false),
        },
        3 => FuzzCoalescingOp::CheckoutAlias {
            target_idx: u.arbitrary().unwrap_or(0),
            addr_mask: u.arbitrary().unwrap_or(0x0F),
            alternate: u.arbitrary().unwrap_or(false),
            excluded_idx: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.arbitrary().unwrap_or(0)),
            verify_accept: u.arbitrary().unwrap_or(true),
            reject_mid_verify: u.arbitrary().unwrap_or(false),
            proxied: u.arbitrary().unwrap_or(false),
            forced_addr: u.arbitrary().unwrap_or(false),
            http_scheme: u.arbitrary().unwrap_or(false),
        },
        4 => FuzzCoalescingOp::RejectAlias {
            checked_out_idx: u.arbitrary().unwrap_or(0),
            target_idx: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzCoalescingOp::DropCheckedOut {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzCoalescingOp::CloseDriver {
            idx: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzCoalescingOp::RetireMultiplex {
            idx: u.arbitrary().unwrap_or(0),
        },
        _ => FuzzCoalescingOp::AdvanceAndPrune {
            advance_ms: u.int_in_range(0..=35_000).unwrap_or(1_000),
        },
    }
}

fn next_exchange_op(u: &mut Unstructured<'_>) -> FuzzExchangeOp {
    match u.int_in_range(0..=23).unwrap_or(0) {
        0 => FuzzExchangeOp::Reserve {
            ticket: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=16).unwrap_or(0)),
        },
        1 => FuzzExchangeOp::ReserveChecked,
        2 => FuzzExchangeOp::AdvanceHandoffSeq {
            bump: u.arbitrary().unwrap_or(1),
        },
        3 => FuzzExchangeOp::H2Submit {
            idx: u.arbitrary().unwrap_or(0),
            chunks: u.arbitrary().unwrap_or(2),
            fail_at_end: u.arbitrary().unwrap_or(false),
            untracked_probe: u.arbitrary().unwrap_or(false),
        },
        4 => FuzzExchangeOp::H2PollBody {
            idx: u.arbitrary().unwrap_or(0),
            advance_bytes: u.arbitrary().unwrap_or(1),
        },
        5 => FuzzExchangeOp::H2IntoInner {
            idx: u.arbitrary().unwrap_or(0),
        },
        6 => FuzzExchangeOp::DropUploadData {
            idx: u.arbitrary().unwrap_or(0),
        },
        7 => FuzzExchangeOp::H2Complete {
            idx: u.arbitrary().unwrap_or(0),
        },
        8 => FuzzExchangeOp::H2Receive {
            idx: u.arbitrary().unwrap_or(0),
            frames: u.arbitrary().unwrap_or(2),
            end_with_trailers: u.arbitrary().unwrap_or(false),
            end_with_error: u.arbitrary().unwrap_or(false),
            initially_empty: u.arbitrary().unwrap_or(false),
        },
        9 => FuzzExchangeOp::PollH2Response {
            idx: u.arbitrary().unwrap_or(0),
        },
        10 => FuzzExchangeOp::DropH2Response {
            idx: u.arbitrary().unwrap_or(0),
        },
        11 => FuzzExchangeOp::DropH2Body {
            idx: u.arbitrary().unwrap_or(0),
        },
        12 => FuzzExchangeOp::DropH2Lease {
            idx: u.arbitrary().unwrap_or(0),
        },
        13 => FuzzExchangeOp::RefundOffer {
            idx: u.arbitrary().unwrap_or(0),
        },
        14 => FuzzExchangeOp::H3Opened {
            idx: u.arbitrary().unwrap_or(0),
        },
        15 => FuzzExchangeOp::H3UploadFinished {
            idx: u.arbitrary().unwrap_or(0),
        },
        16 => FuzzExchangeOp::H3ResponseFinished {
            idx: u.arbitrary().unwrap_or(0),
        },
        17 => FuzzExchangeOp::DropH3Lease {
            idx: u.arbitrary().unwrap_or(0),
        },
        18 => FuzzExchangeOp::Withdraw,
        19 => FuzzExchangeOp::CloseIfUnused,
        20 => FuzzExchangeOp::StopH2DriverAdmission,
        21 => FuzzExchangeOp::ReconcileQueries,
        22 => FuzzExchangeOp::PollChangeFuture,
        _ => FuzzExchangeOp::AdvanceClock {
            delta_ms: u.int_in_range(0..=35_000).unwrap_or(500),
        },
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mode = data[0] % 4;
    let rest = &data[1..];
    let mut u = Unstructured::new(rest);

    match mode {
        0 => {
            // Raw + structured SAN/wildcard/route matching invariants (RFC 9110 §4.3.4/§4.3.5).
            let scheme_is_https = u.arbitrary().unwrap_or(true);
            let port = u
                .arbitrary::<bool>()
                .unwrap_or(true)
                .then(|| u.arbitrary().unwrap_or(443));
            let alternate = u.arbitrary().unwrap_or(false);
            let raw_host = String::from_utf8_lossy(u.take_rest());
            let trimmed = if raw_host.len() > 256 {
                &raw_host[..256]
            } else {
                raw_host.as_ref()
            };
            check_san_and_wildcard_invariants(trimmed, scheme_is_https, port, alternate);
        }
        1 => {
            // Per-pool 421 Rejections LRU eviction & idempotency.
            let op_count = u.int_in_range(1..=48).unwrap_or(8);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                ops.push(next_rejection_op(&mut u));
            }
            run_rejections_sequence(&ops);
        }
        2 => {
            // End-to-end ConnectionPool coalescing, SAN index accounting, and 421 exclusions.
            let max_idle = u.int_in_range(1..=6).unwrap_or(4);
            let idle_timeout_ms = u.int_in_range(50..=15_000).unwrap_or(2_000);
            let lifetime_ms = u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(50..=15_000).unwrap_or(4_000));
            let op_count = u.int_in_range(1..=40).unwrap_or(10);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                ops.push(next_coalescing_op(&mut u));
            }
            run_coalescing_pool_sequence(max_idle, idle_timeout_ms, lifetime_ms, &ops);
        }
        _ => {
            // H2 / H3 ExchangeBudget, H2Lease/H3Lease, H2Body/UploadData, H2Response state machine.
            let config = FuzzExchangeConfig {
                is_h3: u.arbitrary().unwrap_or(false),
                limit: u.int_in_range(1..=8).unwrap_or(2),
                idle_timeout_ms: u.int_in_range(1..=15_000).unwrap_or(1_000),
                lifetime_ms: u
                    .arbitrary::<bool>()
                    .unwrap_or(false)
                    .then(|| u.int_in_range(1..=15_000).unwrap_or(2_000)),
                handoff_only: u.arbitrary().unwrap_or(false),
                track_member_load: u.arbitrary().unwrap_or(false),
                register_h2_driver: u.arbitrary().unwrap_or(true),
            };
            let op_count = u.int_in_range(1..=56).unwrap_or(12);
            let mut ops = Vec::with_capacity(op_count);
            for _ in 0..op_count {
                ops.push(next_exchange_op(&mut u));
            }
            run_exchange_sequence(config, &ops);
        }
    }
});
