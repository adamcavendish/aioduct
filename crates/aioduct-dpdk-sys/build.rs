use std::env;
use std::process::{Command, exit};

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    exit(1);
}

fn main() {
    println!("cargo:rerun-if-changed=csrc/dpdk_shim.c");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");

    let dpdk_enabled = env::var_os("CARGO_FEATURE_DPDK").is_some();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if !dpdk_enabled {
        return;
    }

    if target_os != "linux" {
        fail("aioduct-dpdk-sys `dpdk` feature is only supported on Linux");
    }

    let mut cfg = pkg_config::Config::new();
    cfg.range_version("24.11".."24.12");
    let lib = match cfg.probe("libdpdk") {
        Ok(lib) => lib,
        Err(err) => fail(&format!(
            "failed to locate DPDK 24.11 LTS via pkg-config (`libdpdk`); set PKG_CONFIG_PATH: {err}"
        )),
    };

    let mut build = cc::Build::new();
    build.file("csrc/dpdk_shim.c");
    build.flag("-std=gnu11");
    build.flag("-O2");
    build.flag("-Wall");
    build.flag("-Wextra");
    build.flag("-Wno-unused-parameter");

    // Forward full `pkg-config --cflags libdpdk` (including `-include rte_config.h`
    // and `-march=...` matching the installed DPDK 24.11 LTS build).
    let cflags_out = match Command::new("pkg-config")
        .args(["--cflags", "libdpdk"])
        .output()
    {
        Ok(out) => out,
        Err(err) => fail(&format!(
            "failed to execute `pkg-config --cflags libdpdk`: {err}"
        )),
    };
    if !cflags_out.status.success() {
        fail(&format!(
            "`pkg-config --cflags libdpdk` failed: {}",
            String::from_utf8_lossy(&cflags_out.stderr)
        ));
    }
    let cflags_str = String::from_utf8_lossy(&cflags_out.stdout);
    let mut tokens = cflags_str.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "-include" {
            if let Some(hdr) = tokens.next() {
                build.flag("-include");
                build.flag(hdr);
            }
        } else {
            build.flag(tok);
        }
    }
    build.compile("aioduct_dpdk_shim");

    for path in &lib.link_paths {
        println!("cargo:rustc-link-search=native={}", path.display());
    }
    for name in &lib.libs {
        println!("cargo:rustc-link-lib={name}");
    }
    for arg in &lib.ld_args {
        for flag in arg {
            println!("cargo:rustc-link-arg={flag}");
        }
    }
}
