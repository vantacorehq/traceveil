# Performance benchmark

Run both deterministic workloads in optimized mode:

```sh
cargo bench --bench throughput
```

The benchmark reports input throughput and event throughput for both full-history and bounded-memory summary modes across two workloads:

- **steady-reuse**: 200,000 events across a recurring set of bidirectional flows.
- **high-churn**: 100,000 events with frequent flow turnover, exercising global idle expiry and active-state cleanup.

Each workload is run through both `analyze_reader` (full session history) and `analyze_reader_streaming` (aggregate-only, including graph analytics). The summary path caps anomaly samples at 100 and reports distinct edge and node counts.

Each result includes event count, reconstructed sessions, peak active-flow count, idle-expired flow count, input size and elapsed time. Compare runs on the same machine, power profile and Rust toolchain. The generated workloads are deterministic and require no external capture or network access.
