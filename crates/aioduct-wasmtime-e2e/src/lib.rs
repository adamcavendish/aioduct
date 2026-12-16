//! Workspace-only end-to-end test harness for the Wasmtime WASI-P2 host adapter.
//!
//! Keeping this harness in a separate crate prevents `wasmtime/cranelift` from
//! unifying into `crates/aioduct`'s dev-dependencies and linking into every
//! library integration test binary.
