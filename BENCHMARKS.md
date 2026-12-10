# Performance benchmark

Run both deterministic workloads in optimized mode:

```sh
cargo bench --bench throughput
```

The benchmark reports input throughput and event throughput for two different workloads:

- **steady-reuse**: 200,000 events across a recurring set of bidirectional flows.
- **high-churn**: 100,000 events with frequent flow turnover, exercising global idle expiry and active-state cleanup.

Each result includes event count, reconstructed sessions, peak active-flow count, idle-expired flow count, input size and elapsed time. Compare runs on the same machine, power profile and Rust toolchain. The generated workloads are deterministic and require no external capture or network access.
