mod client_side_load_balancing;
mod connect_handshake_tests;
mod connect_protocol_local_tests;
mod connect_protocol_send_tests;
mod engine_local_tests;
mod engine_send_tests;
mod resolve_tests;
#[cfg(all(
    unix,
    any(
        feature = "smol",
        all(feature = "tokio", feature = "http3", feature = "rustls")
    )
))]
mod unix;

mod base_url_tests;
mod builder_tests;
mod dispatch_machine_tests;
mod execute_machine_tests;
mod flow_tests;
mod proxy_connect_machine_tests;
mod redirect_tests;

use super::*;
use super::{DEFAULT_USER_AGENT, resolve_redirect};
