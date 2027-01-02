use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use aioduct::__fuzz::client_flow_and_auto_tune::{
    apply_address_family, auto_tune_threshold, select_protocol,
};
use aioduct::__fuzz::happy_eyeballs::interleave;
use aioduct::__fuzz::pool::ProtocolHint;
use aioduct::{AddressFamily, AutoTuneConfig};
use bytes::Bytes;
use http::header::{HeaderValue, UPGRADE};
use http::{Method, Request, Version};
use http_body::{Body, Frame, SizeHint};

use crate::virtual_clock::{VirtualClockGuard, virtual_now};

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzAddressFamily {
    Any,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

impl FuzzAddressFamily {
    pub(crate) fn into_inner(self) -> AddressFamily {
        match self {
            Self::Any => AddressFamily::Any,
            Self::Ipv4Only => AddressFamily::Ipv4Only,
            Self::Ipv6Only => AddressFamily::Ipv6Only,
            Self::PreferIpv4 => AddressFamily::PreferIpv4,
            Self::PreferIpv6 => AddressFamily::PreferIpv6,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzAddrKind {
    Ipv4([u8; 4]),
    Ipv6([u16; 8]),
    Ipv4MappedV6([u8; 4]),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FuzzAddrSpec {
    pub(crate) kind: FuzzAddrKind,
    pub(crate) port: u16,
}

impl FuzzAddrSpec {
    pub(crate) fn to_socket_addr(self) -> SocketAddr {
        let ip = match self.kind {
            FuzzAddrKind::Ipv4(octets) => IpAddr::V4(Ipv4Addr::from(octets)),
            FuzzAddrKind::Ipv6(segs) => IpAddr::V6(Ipv6Addr::from(segs)),
            FuzzAddrKind::Ipv4MappedV6(octets) => {
                IpAddr::V6(Ipv4Addr::from(octets).to_ipv6_mapped())
            }
        };
        SocketAddr::new(ip, self.port)
    }
}

fn is_canonical_v4(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv4()
}

fn is_canonical_v6(addr: SocketAddr) -> bool {
    addr.ip().to_canonical().is_ipv6()
}

pub(crate) fn check_address_family_invariants(family: FuzzAddressFamily, specs: &[FuzzAddrSpec]) {
    let af = family.into_inner();
    let input: Vec<SocketAddr> = specs
        .iter()
        .copied()
        .map(FuzzAddrSpec::to_socket_addr)
        .collect();
    let output = apply_address_family(af, input.clone());

    assert_eq!(apply_address_family(af, output.clone()), output);

    match family {
        FuzzAddressFamily::Any => assert_eq!(output, input),
        FuzzAddressFamily::Ipv4Only => {
            let expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter_map(|addr| {
                    let canonical = SocketAddr::new(addr.ip().to_canonical(), addr.port());
                    canonical.is_ipv4().then_some(canonical)
                })
                .collect();
            assert_eq!(output, expected);
            assert!(output.iter().all(|a| a.is_ipv4()));
        }
        FuzzAddressFamily::Ipv6Only => {
            let expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter(|addr| is_canonical_v6(*addr))
                .collect();
            assert_eq!(output, expected);
            assert!(output.iter().all(|a| a.is_ipv6() && is_canonical_v6(*a)));
        }
        FuzzAddressFamily::PreferIpv4 => {
            let mut expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter(|a| is_canonical_v4(*a))
                .collect();
            expected.extend(input.iter().copied().filter(|a| is_canonical_v6(*a)));
            assert_eq!(output, expected);
            assert_eq!(output.len(), input.len());
        }
        FuzzAddressFamily::PreferIpv6 => {
            let mut expected: Vec<SocketAddr> = input
                .iter()
                .copied()
                .filter(|a| is_canonical_v6(*a))
                .collect();
            expected.extend(input.iter().copied().filter(|a| is_canonical_v4(*a)));
            assert_eq!(output, expected);
            assert_eq!(output.len(), input.len());
        }
    }

    let interleaved = interleave(&output);
    assert_eq!(interleaved.len(), output.len());
    if let (Some(first_out), Some(first_int)) = (output.first(), interleaved.first()) {
        assert_eq!(
            first_out.ip().to_canonical().is_ipv4(),
            first_int.ip().to_canonical().is_ipv4()
        );
    }
    if matches!(af, AddressFamily::PreferIpv4) && input.iter().any(|a| is_canonical_v4(*a)) {
        assert!(interleaved.first().is_some_and(|a| is_canonical_v4(*a)));
    }
    if matches!(af, AddressFamily::PreferIpv6) && input.iter().any(|a| is_canonical_v6(*a)) {
        assert!(interleaved.first().is_some_and(|a| is_canonical_v6(*a)));
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzVersionSpec {
    Http09,
    Http10,
    Http11,
    Http2,
    Http3,
}

impl FuzzVersionSpec {
    pub(crate) fn into_version(self) -> Version {
        match self {
            Self::Http09 => Version::HTTP_09,
            Self::Http10 => Version::HTTP_10,
            Self::Http11 => Version::HTTP_11,
            Self::Http2 => Version::HTTP_2,
            Self::Http3 => Version::HTTP_3,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzProtocolHint {
    Auto,
    AutoHttp1,
    Http1,
    Http2,
    Http3,
    H2c,
    AdaptiveH2c,
}

impl FuzzProtocolHint {
    fn into_hint(self) -> ProtocolHint {
        match self {
            Self::Auto => ProtocolHint::Auto,
            Self::AutoHttp1 => ProtocolHint::AutoHttp1,
            Self::Http1 => ProtocolHint::Http1,
            Self::Http2 => ProtocolHint::Http2,
            Self::Http3 => ProtocolHint::Http3,
            Self::H2c => ProtocolHint::H2c,
            Self::AdaptiveH2c => ProtocolHint::AdaptiveH2c,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzBodyHintSpec {
    Exact(u64),
    Bounded { lower: u64, upper: u64 },
    Unbounded(u64),
}

impl FuzzBodyHintSpec {
    fn to_size_hint(self) -> SizeHint {
        match self {
            Self::Exact(n) => SizeHint::with_exact(n),
            Self::Bounded { lower, upper } => {
                let mut hint = SizeHint::new();
                let lo = lower.min(upper);
                let hi = lower.max(upper);
                if lo == hi {
                    if hi < u64::MAX {
                        hint.set_lower(lo);
                        hint.set_upper(hi + 1);
                    } else {
                        hint.set_lower(lo.saturating_sub(1));
                        hint.set_upper(hi);
                    }
                } else {
                    hint.set_lower(lo);
                    hint.set_upper(hi);
                }
                hint
            }
            Self::Unbounded(lower) => {
                let mut hint = SizeHint::new();
                hint.set_lower(lower);
                hint
            }
        }
    }
}

pub(crate) struct CountingHintBody {
    hint: SizeHint,
    polled: AtomicBool,
}

impl CountingHintBody {
    pub(crate) fn new(hint: SizeHint) -> Self {
        Self {
            hint,
            polled: AtomicBool::new(false),
        }
    }
}

impl Body for CountingHintBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.polled.store(true, Ordering::Relaxed);
        Poll::Ready(None)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FuzzAutoTuneInput {
    pub(crate) enabled: bool,
    pub(crate) threshold: u64,
    pub(crate) request_version: FuzzVersionSpec,
    pub(crate) explicit_version: Option<FuzzVersionSpec>,
    pub(crate) explicit_hint: FuzzProtocolHint,
    pub(crate) is_connect: bool,
    pub(crate) has_upgrade_header: bool,
    pub(crate) body_hint: FuzzBodyHintSpec,
}

pub(crate) fn check_auto_tune_invariants(input: FuzzAutoTuneInput) {
    assert_eq!(
        auto_tune_threshold(&AutoTuneConfig::new()),
        AutoTuneConfig::DEFAULT_LARGE_BODY_THRESHOLD
    );
    assert_eq!(AutoTuneConfig::default(), AutoTuneConfig::new());

    let config = AutoTuneConfig::new().large_body_threshold(input.threshold);
    assert_eq!(auto_tune_threshold(&config), input.threshold);

    let mut req = Request::new(CountingHintBody::new(input.body_hint.to_size_hint()));
    *req.version_mut() = input.request_version.into_version();
    if input.is_connect {
        *req.method_mut() = Method::CONNECT;
    }
    if input.has_upgrade_header {
        req.headers_mut()
            .insert(UPGRADE, HeaderValue::from_static("websocket"));
    }

    let explicit_version = input.explicit_version.map(FuzzVersionSpec::into_version);
    let explicit_hint = input.explicit_hint.into_hint();
    let cfg_opt = input.enabled.then_some(&config);

    let selected = select_protocol(cfg_opt, explicit_version, explicit_hint, &req);
    assert!(!req.body().polled.load(Ordering::Relaxed));

    let expected = if !matches!(
        explicit_hint,
        ProtocolHint::Auto | ProtocolHint::AdaptiveH2c
    ) {
        explicit_hint
    } else {
        match (req.version(), explicit_version) {
            (Version::HTTP_11, None) => {
                if input.is_connect || input.has_upgrade_header {
                    ProtocolHint::Auto
                } else if !input.enabled {
                    explicit_hint
                } else if req
                    .body()
                    .size_hint()
                    .exact()
                    .is_some_and(|size| size >= input.threshold)
                {
                    ProtocolHint::Http1
                } else {
                    explicit_hint
                }
            }
            (Version::HTTP_10 | Version::HTTP_11, _) => ProtocolHint::AutoHttp1,
            (Version::HTTP_2, _) => ProtocolHint::Http2,
            _ => ProtocolHint::Auto,
        }
    };
    assert_eq!(selected, expected);

    if input.enabled
        && matches!(
            explicit_hint,
            ProtocolHint::Auto | ProtocolHint::AdaptiveH2c
        )
        && req.version() == Version::HTTP_11
        && explicit_version.is_none()
        && !input.is_connect
        && !input.has_upgrade_header
        && let FuzzBodyHintSpec::Exact(size) = input.body_hint
    {
        if selected == ProtocolHint::Http1 {
            let larger_req = Request::new(CountingHintBody::new(SizeHint::with_exact(
                size.saturating_add(1),
            )));
            assert_eq!(
                select_protocol(Some(&config), None, explicit_hint, &larger_req),
                ProtocolHint::Http1
            );
            let lower_cfg =
                AutoTuneConfig::new().large_body_threshold(input.threshold.saturating_sub(1));
            assert_eq!(
                select_protocol(Some(&lower_cfg), None, explicit_hint, &req),
                ProtocolHint::Http1
            );
        } else if size > 0 {
            let smaller_req = Request::new(CountingHintBody::new(SizeHint::with_exact(size - 1)));
            assert_eq!(
                select_protocol(Some(&config), None, explicit_hint, &smaller_req),
                explicit_hint
            );
        }

        let clock = VirtualClockGuard::enter();
        let before = virtual_now();
        let _ = select_protocol(Some(&config), None, explicit_hint, &req);
        assert_eq!(virtual_now(), before);
        assert_eq!(clock.pending_timers(), 0);
    }
}
