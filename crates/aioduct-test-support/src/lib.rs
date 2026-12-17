pub mod mixed_chain;
pub mod observation;
pub mod proxy_incoming_multipart;
#[cfg(not(target_arch = "wasm32"))]
pub mod tcp_race;

/// Generates a fresh password for a loopback authentication test.
pub fn random_password() -> String {
    let mut secret = [0u8; 16];
    aioduct_test_server::tls::crypto_provider_value()
        .secure_random
        .fill(&mut secret)
        .expect("generate a test password");
    format!("{:032x}", u128::from_be_bytes(secret))
}

/// Expand `#[test]` functions for `impl HttpClient` cases inside a runtime's
/// `contract::<runtime>::core` module.
#[macro_export]
macro_rules! native_client_cases {
    ($runtime:ident, $client:ident; $($case:ident),+ $(,)?) => {
        $(
            #[test]
            fn $case() {
                use aioduct::RuntimeCompletion as _;
                aioduct::runtime::$runtime::block_on(async {
                    super::super::super::$case(aioduct::$client::new()).await;
                })
                .unwrap();
            }
        )+
    };
}

/// Run each `impl HttpClient` async case with a fresh native client on its own executor,
/// organized under the canonical `contract::<runtime>::core::<case>` module topology.
/// Feature gates expand in the integration test, where client features are selected.
#[macro_export]
macro_rules! native_client_tests {
    ($($case:ident),+ $(,)?) => {
        mod contract {
            #[cfg(feature = "tokio")]
            mod tokio {
                mod core {
                    $crate::native_client_cases!(
                        TokioRuntime,
                        TokioClient;
                        $($case),+
                    );
                }
            }

            #[cfg(feature = "smol")]
            mod smol {
                mod core {
                    $crate::native_client_cases!(
                        SmolRuntime,
                        SmolClient;
                        $($case),+
                    );
                }
            }

            #[cfg(feature = "compio")]
            mod compio {
                mod core {
                    $crate::native_client_cases!(
                        CompioRuntime,
                        CompioClient;
                        $($case),+
                    );
                }
            }
        }
    };
}
