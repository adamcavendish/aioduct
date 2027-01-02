pub mod mixed_chain;
pub mod observation;
pub mod proxy_incoming_multipart;
#[cfg(not(target_arch = "wasm32"))]
pub mod tcp_race;

/// Dedicated background Tokio `current_thread` host for loopback test servers.
///
/// Always bind and hold `LoopbackThread` **outside** the client runtime's
/// `block_on(...)` scope so `Drop` joins the server thread after the client
/// drops rather than blocking a single-threaded client executor (`compio` /
/// `smol`).
#[cfg(not(target_arch = "wasm32"))]
pub struct LoopbackThread {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl LoopbackThread {
    pub fn spawn<T: Send + 'static>(
        server: impl std::future::Future<Output = T> + Send + 'static,
    ) -> (Self, T) {
        let (ready, started) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build loopback server runtime")
                .block_on(async move {
                    let info = server.await;
                    let _ = ready.send(info);
                    let _ = stopped.await;
                });
        });
        let info = started.recv().expect("loopback server startup info");
        (
            Self {
                stop: Some(stop),
                thread: Some(thread),
            },
            info,
        )
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for LoopbackThread {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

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
