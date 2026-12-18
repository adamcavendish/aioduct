#![no_main]

use aioduct::__fuzz::h2c_probe::{FuzzH2cOp, run_h2c_probe_sequence};
use aioduct::__fuzz::proxy_connect::{FuzzProxyHopKind, FuzzStepFault, run_proxy_connect_sequence};
use aioduct::__fuzz::throttle::{FuzzThrottleOp, run_rate_limiter_sequence};
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

fn pick_hop(u: &mut Unstructured<'_>) -> FuzzProxyHopKind {
    match u.int_in_range(0..=5).unwrap_or(0) {
        0 => FuzzProxyHopKind::Http,
        1 => FuzzProxyHopKind::Https,
        2 => FuzzProxyHopKind::Socks4,
        3 => FuzzProxyHopKind::Socks4a,
        4 => FuzzProxyHopKind::Socks5,
        _ => FuzzProxyHopKind::Socks5h,
    }
}

fn pick_fault(u: &mut Unstructured<'_>) -> FuzzStepFault {
    match u.int_in_range(0..=10).unwrap_or(0) {
        0..=2 => FuzzStepFault::Ok,
        3 => FuzzStepFault::IoReset,
        4 => FuzzStepFault::IoRefused,
        5 => FuzzStepFault::IoBrokenPipe,
        6 => FuzzStepFault::Timeout,
        7 => FuzzStepFault::ConnectTimeout,
        8 => FuzzStepFault::TlsError,
        9 => FuzzStepFault::SocksRejectRetryable,
        _ => match u.int_in_range(0..=2).unwrap_or(0) {
            0 => FuzzStepFault::HttpConnectAuth,
            1 => FuzzStepFault::SocksRejectFatal,
            _ => FuzzStepFault::DeadlineExpired,
        },
    }
}

fn next_h2c_op(u: &mut Unstructured<'_>) -> FuzzH2cOp {
    match u.int_in_range(0..=6).unwrap_or(0) {
        0 => FuzzH2cOp::BeginProbe {
            endpoint_idx: u.int_in_range(0..=15).unwrap_or(0),
            https: u.arbitrary().unwrap_or(false),
            use_proxy_targets: u.arbitrary().unwrap_or(false),
            member_gen: u
                .arbitrary::<bool>()
                .unwrap_or(false)
                .then(|| u.int_in_range(0..=3).unwrap_or(0)),
        },
        1 => FuzzH2cOp::ConfirmH2c {
            token_idx: u.arbitrary().unwrap_or(0),
        },
        2 => FuzzH2cOp::RejectH2c {
            token_idx: u.arbitrary().unwrap_or(0),
        },
        3 => FuzzH2cOp::ConfirmH1 {
            token_idx: u.arbitrary().unwrap_or(0),
        },
        4 => FuzzH2cOp::DropToken {
            token_idx: u.arbitrary().unwrap_or(0),
        },
        5 => FuzzH2cOp::Query {
            endpoint_idx: u.int_in_range(0..=15).unwrap_or(0),
            https: u.arbitrary().unwrap_or(false),
        },
        _ => FuzzH2cOp::AdvanceClock {
            ms: u.int_in_range(0..=30_000).unwrap_or(100),
        },
    }
}

fn next_throttle_op(u: &mut Unstructured<'_>) -> FuzzThrottleOp {
    match u.int_in_range(0..=2).unwrap_or(0) {
        0 => FuzzThrottleOp::TryAcquire,
        1 => FuzzThrottleOp::WaitDuration,
        _ => FuzzThrottleOp::AdvanceNanos(u.int_in_range(0..=10_000_000_000).unwrap_or(1_000_000)),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }

    let mut u = Unstructured::new(data);
    let mode = u.int_in_range(0..=2).unwrap_or(0);

    if mode == 0 || mode == 2 {
        let https_origin = u.arbitrary().unwrap_or(false);
        let hop1 = pick_hop(&mut u);
        let hop2 = u
            .arbitrary::<bool>()
            .unwrap_or(false)
            .then(|| pick_hop(&mut u));
        let adaptive_h2c = u.arbitrary().unwrap_or(true);
        let require_h2_settings = u.arbitrary().unwrap_or(false);
        let tls_missing_error = u.arbitrary().unwrap_or(false);
        let first_proxy_count = u.int_in_range(1..=3).unwrap_or(1);
        let first_target_count = u.int_in_range(0..=2).unwrap_or(1);
        let second_target_count = u.int_in_range(0..=2).unwrap_or(1);

        let fault_count = u.int_in_range(1..=24).unwrap_or(4);
        let mut faults = Vec::with_capacity(fault_count);
        for _ in 0..fault_count {
            faults.push(pick_fault(&mut u));
        }

        run_proxy_connect_sequence(
            https_origin,
            hop1,
            hop2,
            adaptive_h2c,
            require_h2_settings,
            tls_missing_error,
            first_proxy_count,
            first_target_count,
            second_target_count,
            &faults,
        );
    }

    if mode == 1 || mode == 2 {
        let ttl_ms = u.int_in_range(1..=10_000).unwrap_or(500);
        let h2c_count = u.int_in_range(1..=32).unwrap_or(6);
        let mut h2c_ops = Vec::with_capacity(h2c_count);
        for _ in 0..h2c_count {
            h2c_ops.push(next_h2c_op(&mut u));
        }
        run_h2c_probe_sequence(ttl_ms, &h2c_ops);

        let max_tokens = match u.int_in_range(0..=3).unwrap_or(0) {
            0 => 0,
            1 => 1,
            2 => u.int_in_range(2..=16).unwrap_or(4),
            _ => u.int_in_range(1..=1_000).unwrap_or(100),
        };
        let per_ns = match u.int_in_range(0..=3).unwrap_or(0) {
            0 => 0,
            1 => 1,
            2 => 1_000_000_000,
            _ => u.int_in_range(1..=60_000_000_000).unwrap_or(1_000_000),
        };
        let t_count = u.int_in_range(1..=24).unwrap_or(6);
        let mut t_ops = Vec::with_capacity(t_count);
        for _ in 0..t_count {
            t_ops.push(next_throttle_op(&mut u));
        }
        run_rate_limiter_sequence(max_tokens, per_ns, &t_ops);
    }
});
