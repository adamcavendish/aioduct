use aioduct_example_support::wasmtime_host;

use aioduct::wasmtime::WasiHttpHost;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let observer = wasmtime_host::host_observer("wasmtime-host-tokio");
    wasmtime_host::run_with_host("tokio", &observer, |origin| {
        Ok(WasiHttpHost::builder()
            .transport(aioduct::TokioClient::builder().observer(observer).build()?)
            .policy(wasmtime_host::policy_for_origin(origin)?)
            .build()?)
    })
    .await?;
    observer.complete();
    Ok(())
}
