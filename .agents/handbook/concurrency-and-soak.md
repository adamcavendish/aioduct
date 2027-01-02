# Concurrency, rolling membership, and soak tests

Patterns and verification criteria for multi-backend load balancing, live
endpoint discovery updates, passive isolation/recovery, and high-concurrency
soak runs.

## Avoiding false-green fault and LB tests

- **Inject dial faults on cold backends, not warm HTTP/2 peers.** An
  established HTTP/2 connection multiplexes requests over its existing socket,
  so flipping a connector-level fault flag on an already-warm peer never reaches
  `connect()` and produces `isolated=0` while all requests still pass. To
  exercise passive isolation and recovery, fault an entering cold backend
  *before* publishing it into the active endpoint snapshot, assert
  `EndpointEventKind::Isolated` fires, clear the fault while it remains in the
  active window, and assert `EndpointEventKind::Recovered` plus resumed hits.
- **Pair error-free completion with structural convergence.** Every concurrent
  LB or rolling test should verify all of:
  - `err == 0` and all expected responses match their backend identity;
  - observer event counts (`member_added`, `member_removed`, `isolated`,
    `recovered`) match the scenario transitions;
  - per-backend hit distribution confirms no active backend was starved;
  - `client.pool_stats().waiters == 0` and every backend reports
    `in_flight() == 0` after traffic drains.

## Core multi-backend test shapes

- **Warm fan-out and steady-state balance**: establish one connection per peer
  first, then issue overlapping concurrent HTTP/2 requests and assert tight
  per-backend distribution with `connections == 1` reuse.
- **Heterogeneous latency shifting**: mix fast peers with a slow peer whose
  delay stays inside the request timeout; assert least-outstanding-requests
  shifts the majority of requests to fast peers while producing zero passive
  isolation events.
- **Three-stage rolling replacement**:
  1. Stabilize traffic on wave 1.
  2. Expand published endpoints to `[wave 1 + wave 2]` and wait until wave 2
     absorbs concurrent traffic.
  3. Withdraw wave 1, trigger graceful shutdown on wave 1 peers, allow
     in-flight dispatches to finish, and assert subsequent traffic lands
     exclusively on wave 2 with zero errors.
- **Real DNS dual-stack rolling**: drive `DnsResolver` against a loopback UDP
  mock DNS server across `A` -> `A+AAAA` -> `AAAA` transitions under concurrent
  HTTP/2 traffic so cache refresh, family merging, and pool drain execute end
  to end.

## Running manual soak entrypoints

Run the three-runtime rolling soak suite sequentially with stdout visible:

```bash
cargo test -p aioduct --test integration_transport \
  --features tokio,smol,compio,dns \
  transport::endpoint_dispatch::rolling_concurrency::soak \
  -- --ignored --nocapture --test-threads=1
```

Tune workload intensity with environment variables:

| Variable | Default | Controls |
| --- | --- | --- |
| `AIODUCT_SOAK_SECS` | `10` | Soak duration in seconds |
| `AIODUCT_SOAK_CONCURRENCY` | `48` | Concurrent worker tasks issuing requests |
| `AIODUCT_SOAK_BACKENDS` | `8` | Active sliding-window size (total pool = `2x`) |
| `AIODUCT_SOAK_ROLL_MS` | `500` | Endpoint snapshot rolling interval |
| `AIODUCT_SOAK_FAULT_MS` | `400` | Cold-backend fault duration before recovery |

Keep soak observers constant-memory (atomic counters instead of unbounded event
logs) and confirm open FD counts remain flat across the run. When reading RSS
trends during long runs, account for the test harness's in-memory per-request
`u64` latency sample vector alongside transport memory.
