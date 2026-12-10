# Performance benchmark

Run the deterministic 200,000-event workload in optimized mode:

```sh
cargo bench --bench throughput
```

The benchmark reports event count, reconstructed session count, input size, elapsed time and input throughput. Run it on an otherwise idle machine and compare results on the same hardware and Rust toolchain. The generated workload is deterministic and requires no external capture or network access.
