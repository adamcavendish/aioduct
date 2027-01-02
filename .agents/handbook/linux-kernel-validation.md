# Real Linux kernel and `io_uring` validation

Verification procedures for Linux kernel features that macOS development hosts
cannot exercise. Keep machine- or cluster-specific credentials, hostnames, and
namespaces out of tracked repository files.

## Platform coverage boundary

| Platform | Primary validation scope | Compio driver |
| --- | --- | --- |
| Linux (`Seccomp: 0`) | Real `io_uring`, `SO_BINDTODEVICE`, `TCP_FASTOPEN_CONNECT`, UDP GSO/GRO/ECN, DPDK | `DriverType::IoUring` |
| Linux (`Seccomp: 2`) | Seccomp-blocked `io_uring` -> `Poll` fusion fallback, dual-stack Linux sockets | `DriverType::Poll` (fallback) |
| macOS (local host) | Multi-runtime dev loop (`tokio`, `smol`, `compio`, `blocking`), WASI-P2, Miri, fuzzing | `DriverType::Poll` (`kqueue`) |
| Windows (PR CI) | `x86_64-pc-windows-msvc` builds and Windows socket/IOCP paths | `DriverType::IOCP` |

## Proving `io_uring` vs `Poll` fallback

Verify which driver Compio selected on Linux rather than inferring it from a
passing test: Compio falls back to `Poll` whenever `io_uring_setup` is filtered
by seccomp.

1. **Check the container's seccomp mode** before interpreting results:
   `grep -E '^Seccomp' /proc/self/status` (`0` = unrestricted kernel
   `io_uring`; `2` = seccomp filter active).
2. **Verify the driver policy unit test in both modes**:
   - On `Seccomp: 0`: run with `AIODUCT_REQUIRE_IO_URING=1` against
     `runtime::compio_rt::tests::compio_driver_backend_matches_platform_policy`
     so a fallback to `Poll` fails immediately.
   - On `Seccomp: 2`: run the same test *without* `AIODUCT_REQUIRE_IO_URING=1`
     to verify clean fusion fallback to `DriverType::Poll`.
3. **Probe live `io_uring` FDs during integration and soak runs**: while the
   Compio test binary is running, sample `/proc/<pid>/fd` and
   `/proc/<pid>/status` at early and late timestamps:
   - Confirm `ls -l /proc/<pid>/fd | grep -c io_uring` is `>= 1` (proving live
     `anon_inode:[io_uring]` rings in the actual test process).
   - Confirm total open FDs stay flat across rolling membership changes and
     compare `VmRSS` growth against expected harness allocations.
4. **Bisect Compio-only Linux flakes differentially across `Seccomp: 2` and
   `Seccomp: 0`**: run the exact same compiled test binary in sequential and
   parallel loops (for example 50 sequential + 8x25 parallel) on both
   `Seccomp: 2` (`Poll` fallback) and `Seccomp: 0`
   (`AIODUCT_REQUIRE_IO_URING=1`). Passing cleanly on macOS `kqueue` and Linux
   `Poll` while failing only under `Seccomp: 0` isolates a completion-I/O
   timing, in-flight send, or cancellation race before touching protocol code.

## Separating container constraints from regressions

- **IPv4-only loopback containers**: inspect
  `/proc/sys/net/ipv6/conf/lo/disable_ipv6` when dual-stack tests using
  `dual_stack_tcp_listeners` fail on `::1` bind with `EADDRNOTAVAIL`
  (`os error 99`). When loopback IPv6 is disabled (`1`), treat that as an
  environment constraint and validate the dual-stack tests on a dual-stack
  Linux host or CI rather than weakening the test assertions.

## Cross-host Linux test binary hygiene

When compiling Linux test binaries on a build host and executing them on a
separate unrestricted kernel host (for example, one with an older toolchain):

- Confirm glibc forward compatibility (`ldd --version` on build host <= run
  host).
- Run `strip` on debug test binaries before transfer, compress with `tar -czf`,
  chunk large archives if the transport has stream-size limits, and verify
  `sha256sum` on the target before execution.
- Stage all temporary sources, target artifacts, and binaries inside a unique
  per-run directory such as `/tmp/aioduct-<run-id>/`, and remove only that
  directory after testing—never run wildcard deletes over shared `/tmp` paths
  that may hold unrelated logs.
