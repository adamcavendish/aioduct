use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use super::lookup_all;
use crate::{AioductError, MonoTime, ResolveRequest, RuntimeCompletion};

#[test]
fn empty_system_address_list_is_an_error() {
    let empty: &[SocketAddr] = &[];
    let error = lookup_all(empty).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    assert!(AioductError::from(error).is_dns());
}

#[test]
fn custom_runtime_inherits_system_dns_without_a_tokio_context() {
    struct CustomRuntime;

    impl RuntimeCompletion for CustomRuntime {
        type Mode = crate::mode::SendMode;
        type Sleep = <crate::runtime::resolve_plan::TestRuntime as RuntimeCompletion>::Sleep;

        fn now() -> MonoTime {
            crate::runtime::resolve_plan::TestRuntime::now()
        }

        fn system_time() -> std::time::SystemTime {
            crate::runtime::resolve_plan::TestRuntime::system_time()
        }

        fn sleep(duration: Duration) -> Self::Sleep {
            crate::runtime::resolve_plan::TestRuntime::sleep(duration)
        }

        fn sleep_until(deadline: MonoTime) -> Self::Sleep {
            crate::runtime::resolve_plan::TestRuntime::sleep_until(deadline)
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    let resolver = CustomRuntime::default_resolver().unwrap();
    let addresses = CustomRuntime::block_on(
        resolver
            .resolve(ResolveRequest::new("localhost", 8080))
            .drive::<CustomRuntime>(),
    )
    .unwrap()
    .unwrap();
    assert!(!addresses.is_empty());
    assert!(addresses[0].ip().is_loopback());
    assert_eq!(addresses[0].port(), 8080);
}
