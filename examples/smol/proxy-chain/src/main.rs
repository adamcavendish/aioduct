use aioduct_example_support::smol_threads;

use std::env;

use aioduct::{ProxyChain, ProxyConfig, SmolClient};

fn parse_proxy(value: &str) -> Result<ProxyConfig, aioduct::AioductError> {
    ProxyConfig::detect_from_url(value)
        .ok_or_else(|| aioduct::AioductError::InvalidUrl("invalid proxy URL".into()))
}

fn main() -> Result<(), aioduct::AioductError> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    smol::block_on(async {
        let args = env::args().skip(1).collect::<Vec<_>>();
        if args.len() != 3 {
            eprintln!("Usage: proxy-chain <first-proxy-url> <second-proxy-url> <target-url>");
            return Ok(());
        }

        let chain = ProxyChain::new(vec![parse_proxy(&args[0])?, parse_proxy(&args[1])?]);
        let client = SmolClient::builder().proxy_chain(chain).build()?;
        let response = client.get(&args[2])?.send().await?;

        println!("{:?} {}", response.version(), response.status());
        Ok(())
    })
}
