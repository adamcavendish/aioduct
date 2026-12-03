use aioduct_example_support::wasmtime_host;

use aioduct::wasmtime::{CompioHostTransport, WasiHttpHost};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let observer = wasmtime_host::host_observer("wasmtime-host-compio");
    compio_runtime::Runtime::new()?.block_on(async {
        wasmtime_host::run_with_host("compio", &observer, |origin| {
            Ok(WasiHttpHost::builder()
                .transport(CompioHostTransport::from_builder_factory(move || {
                    aioduct::CompioClient::builder().observer(observer)
                })?)
                .policy(wasmtime_host::policy_for_origin(origin)?)
                .build()?)
        })
        .await?;
        observer.complete();
        Ok(())
    })
}
