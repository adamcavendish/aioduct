use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioduct::__fuzz::client_flow_and_auto_tune::{FuzzFlowCore, apply_address_family};
use aioduct::AddressFamily;
use aioduct::dns::DnsError;
use aioduct::error::{AioductError, IoError};
use aioduct::runtime::{Resolve, ResolvePlan, ResolveRequest};
use http::Uri;
use http::uri::Authority;

use crate::auto_tune::{FuzzAddrSpec, FuzzAddressFamily};
use crate::virtual_clock::{FuzzRuntime, VirtualClockGuard, poll_with_clock};

#[derive(Clone, Debug)]
pub(crate) enum FuzzResolveErrorKind {
    None,
    Unsupported,
    DnsRcode(u16),
    ConnectTimeout,
    IoTimedOut,
    OtherIo,
}

#[derive(Clone, Debug)]
pub(crate) struct FuzzResolveInput {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) default_port: u16,
    pub(crate) address_family: FuzzAddressFamily,
    pub(crate) has_resolver: bool,
    pub(crate) resolve_error: FuzzResolveErrorKind,
    pub(crate) resolve_addrs: Vec<FuzzAddrSpec>,
    pub(crate) has_deadline: bool,
    pub(crate) deadline_offset_ms: u32,
    pub(crate) client_side_load_balancing: bool,
    pub(crate) use_proxy: bool,
    pub(crate) force_addr: Option<FuzzAddrSpec>,
    pub(crate) sleep_before_answer_ms: u16,
}

struct ScriptedResolver {
    calls: Arc<AtomicUsize>,
    seen_host: Arc<Mutex<Option<String>>>,
    seen_port: Arc<Mutex<Option<u16>>>,
    seen_family: Arc<Mutex<Option<AddressFamily>>>,
    seen_timeout: Arc<Mutex<Option<Option<Duration>>>>,
    sleep_before_answer: Duration,
    result: Result<Vec<SocketAddr>, AioductError>,
}

impl Resolve for ScriptedResolver {
    fn resolve(&self, request: ResolveRequest) -> ResolvePlan {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut slot) = self.seen_host.lock() {
            *slot = Some(request.host.clone());
        }
        if let Ok(mut slot) = self.seen_port.lock() {
            *slot = Some(request.port);
        }
        if let Ok(mut slot) = self.seen_family.lock() {
            *slot = Some(request.address_family);
        }
        if let Ok(mut slot) = self.seen_timeout.lock() {
            *slot = Some(request.timeout);
        }
        let result = self.result.clone();
        let delay = self.sleep_before_answer;
        ResolvePlan::from_future(async move {
            if !delay.is_zero() {
                let _ = delay;
            }
            result
        })
    }
}

fn expected_ip_literal(host: &str) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok().or_else(|| {
        host.strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6)
    })
}

pub(crate) fn check_resolve_invariants(input: FuzzResolveInput) {
    let clock = VirtualClockGuard::enter();
    let af = input.address_family.into_inner();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen_host = Arc::new(Mutex::new(None));
    let seen_port = Arc::new(Mutex::new(None));
    let seen_family = Arc::new(Mutex::new(None));
    let seen_timeout = Arc::new(Mutex::new(None));

    let scripted_addrs: Vec<SocketAddr> = input
        .resolve_addrs
        .iter()
        .copied()
        .map(FuzzAddrSpec::to_socket_addr)
        .collect();
    let resolver_result = match &input.resolve_error {
        FuzzResolveErrorKind::None => Ok(scripted_addrs.clone()),
        FuzzResolveErrorKind::Unsupported => Err(AioductError::Unsupported("no support".into())),
        FuzzResolveErrorKind::DnsRcode(rcode) => {
            Err(AioductError::Dns(DnsError::ServerRcode { rcode: *rcode }))
        }
        FuzzResolveErrorKind::ConnectTimeout => Err(AioductError::ConnectTimeout),
        FuzzResolveErrorKind::IoTimedOut => Err(AioductError::Io(IoError::new(
            io::ErrorKind::TimedOut,
            "timed out",
        ))),
        FuzzResolveErrorKind::OtherIo => Err(AioductError::Io(IoError::new(
            io::ErrorKind::ConnectionRefused,
            "refused",
        ))),
    };

    let resolver = input.has_resolver.then(|| {
        Arc::new(ScriptedResolver {
            calls: calls.clone(),
            seen_host: seen_host.clone(),
            seen_port: seen_port.clone(),
            seen_family: seen_family.clone(),
            seen_timeout: seen_timeout.clone(),
            sleep_before_answer: Duration::from_millis(u64::from(input.sleep_before_answer_ms)),
            result: resolver_result,
        }) as Arc<dyn Resolve>
    });

    let core =
        FuzzFlowCore::for_resolve::<FuzzRuntime>(af, input.client_side_load_balancing, resolver);
    let offset = input
        .has_deadline
        .then(|| Duration::from_millis(u64::from(input.deadline_offset_ms)));

    let res = poll_with_clock(
        &clock,
        core.resolve_all_authority::<FuzzRuntime>(&input.host, input.port, offset),
    );
    assert_eq!(clock.pending_timers(), 0);

    if let Some(ip) = expected_ip_literal(&input.host) {
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert_eq!(res, Ok(vec![SocketAddr::new(ip, input.port)]));
    } else if !input.has_resolver {
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(
            matches!(res, Err(AioductError::InvalidUrl(ref msg)) if msg.contains("no DNS resolver"))
        );
    } else {
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            seen_host.lock().ok().and_then(|g| g.clone()),
            Some(input.host.clone())
        );
        assert_eq!(seen_port.lock().ok().and_then(|g| *g), Some(input.port));
        assert_eq!(seen_family.lock().ok().and_then(|g| *g), Some(af));
        assert_eq!(seen_timeout.lock().ok().and_then(|g| *g), Some(offset));

        match input.resolve_error {
            FuzzResolveErrorKind::None => {
                let expected = apply_address_family(af, scripted_addrs);
                if expected.is_empty() {
                    assert!(matches!(res, Err(AioductError::InvalidUrl(_))));
                } else {
                    assert_eq!(res, Ok(expected.clone()));
                    let first = poll_with_clock(
                        &clock,
                        core.resolve_authority_raw::<FuzzRuntime>(&input.host, input.port),
                    );
                    assert_eq!(first, Ok(expected[0]));
                }
            }
            FuzzResolveErrorKind::Unsupported => {
                assert!(matches!(res, Err(AioductError::Unsupported(_))));
            }
            FuzzResolveErrorKind::DnsRcode(rcode) => {
                assert!(matches!(
                    res,
                    Err(AioductError::Dns(DnsError::ServerRcode { rcode: got })) if got == rcode
                ));
            }
            FuzzResolveErrorKind::ConnectTimeout | FuzzResolveErrorKind::IoTimedOut => {
                assert!(res.as_ref().is_err_and(AioductError::is_timeout));
            }
            FuzzResolveErrorKind::OtherIo => {
                assert!(matches!(res, Err(AioductError::InvalidUrl(_))));
            }
        }
    }

    let auth_candidates = [input.host.clone(), format!("{}:{}", input.host, input.port)];
    for auth_str in auth_candidates {
        let Ok(authority) = auth_str.parse::<Authority>() else {
            continue;
        };
        let expected_port = authority.port_u16().unwrap_or(input.default_port);
        let auth_is_ip = expected_ip_literal(authority.host()).is_some();
        assert_eq!(
            core.load_balancing_applies(&authority),
            input.client_side_load_balancing && !auth_is_ip
        );

        let before_calls = calls.load(Ordering::Relaxed);
        let auth_res = poll_with_clock(
            &clock,
            core.resolve_authority::<FuzzRuntime>(&authority, input.default_port),
        );
        if auth_is_ip {
            assert_eq!(calls.load(Ordering::Relaxed), before_calls);
            assert_eq!(auth_res.map(|a| a.port()), Ok(expected_port));
        }

        if let Ok(uri) = format!("http://{authority}/path").parse::<Uri>() {
            let force_addr = input.force_addr.map(FuzzAddrSpec::to_socket_addr);
            if let Some(balanced) = core.balanced_route(&uri, input.use_proxy, force_addr) {
                if !input.client_side_load_balancing || auth_is_ip {
                    assert_eq!(balanced, Ok(false));
                } else if input.use_proxy {
                    assert!(matches!(balanced, Err(AioductError::Unsupported(_))));
                } else {
                    assert_eq!(balanced, Ok(force_addr.is_none()));
                }
            }
        }
    }
    assert_eq!(clock.pending_timers(), 0);
}
