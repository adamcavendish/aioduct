use aioduct::RuntimeCompletion;
use aioduct_test_server::h1::{H1Server, hello};
use http::StatusCode;

macro_rules! tcp_options_contract {
    ($name:ident, $runtime:ident, $client:ident) => {
        pub mod $name {
            pub mod core {
                use aioduct::runtime::$runtime;
                use aioduct::$client as Client;

                use super::super::super::{H1Server, RuntimeCompletion, StatusCode, hello};

                #[test]
                fn tcp_fast_open_direct() {
                    let server = H1Server::spawn(hello);
                    let addr = server.addr;

                    $runtime::block_on(async {
                        let client = Client::builder().tcp_fast_open(true).build().unwrap();
                        let resp = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(resp.status(), StatusCode::OK);
                        assert_eq!(resp.text().await.unwrap(), "hello aioduct");
                    })
                    .unwrap();
                }
            }
        }
    };
}

pub mod contract {
    #[cfg(feature = "tokio")]
    tcp_options_contract!(tokio, TokioRuntime, TokioClient);

    #[cfg(feature = "smol")]
    tcp_options_contract!(smol, SmolRuntime, SmolClient);

    #[cfg(feature = "compio")]
    tcp_options_contract!(compio, CompioRuntime, CompioClient);
}
