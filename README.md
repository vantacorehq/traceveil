# Traceveil

[![CI](https://github.com/vantacorehq/traceveil/actions/workflows/ci.yml/badge.svg)](https://github.com/vantacorehq/traceveil/actions/workflows/ci.yml) ![Rust](https://img.shields.io/badge/Rust-2021-DEA584?logo=rust&logoColor=white) ![License: MIT](https://img.shields.io/badge/License-MIT-8A7BDA)

<p align="center">
  <img src="docs/architecture.svg" alt="Trace analytics pipeline" width="100%">
</p>
Traceveil reconstructs bidirectional network sessions from newline-delimited flow events and produces machine-readable traffic summaries and communication graphs. It reads captures incrementally, correlates bidirectional flows, and emits deterministic session, host and protocol intelligence.

## Capabilities

- Streaming JSONL ingestion with line-specific validation.
- Bidirectional flow correlation across source/destination direction.
- Session boundaries based on configurable inactivity windows.
- Per-direction packet and byte accounting, protocol and flag aggregation.
- High-volume session detection with configurable thresholds.
- Outbound fan-out burst analysis: identifies hosts contacting at least 10 distinct peers within a 10-second window.
- Directed graph analytics: weighted PageRank, weakly connected components, in/out degree, reciprocal peer degree and directional byte totals.
- JSON analysis, GraphML, CSV timeline, ranked host/protocol insights and a self-contained interactive HTML graph.
- Bounded-memory summary mode: finalized sessions are aggregated immediately; completed session history is not retained and anomaly output is capped to 100 samples.
- A reusable Rust library as well as the command-line interface.

## Build

Requires Rust 1.85 or newer.

```sh
cargo build --release
cargo test --all-targets
```

## Event format

Each non-empty line is one event. Timestamps are Unix epoch milliseconds. IP addresses must be valid IPv4 or IPv6 literals.

```json
{"timestamp_ms":1735689600000,"src_ip":"10.0.0.10","src_port":51820,"dst_ip":"203.0.113.20","dst_port":443,"protocol":"TCP","bytes":1460,"packets":1,"flags":["ACK"]}
```

Required fields are `timestamp_ms`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, and `bytes`. `packets` defaults to 1 and `flags` defaults to an empty list. Events must be ordered by non-decreasing timestamp. Each JSONL record is limited to 1 MiB (including its line ending); oversized records are rejected before JSON parsing.

## CLI

```sh
traceveil analyze capture.jsonl --json-out report.json --graphml-out flows.graphml --timeline-out timeline.csv --html-out flows.html --insights-out insights.json
cat capture.jsonl | traceveil analyze - --burst-bytes 250000
traceveil analyze capture.jsonl --stream-summary --json-out summary.json
traceveil analyze capture.jsonl --idle-timeout-ms 60000 --burst-bytes 5000000
```

The CSV timeline contains one chronologically ordered row per reconstructed session, including duration and directional byte totals. The full JSON report contains reconstructed `sessions`, detected `anomalies`, directed host `edges`, capture counters and lifecycle metrics (`peak_active_flows`, `idle_expired_flows`). GraphML output can be opened by graph-analysis tools such as Gephi and yEd. The standalone HTML graph runs locally in a browser. `--stream-summary` emits aggregate counters, directed edges, weighted graph analytics, online periodic-flow correlation and up to 100 anomaly samples without retaining the completed session history; it cannot be combined with session-history exports. The insights export ranks hosts by bidirectional traffic, breaks down protocols, identifies the busiest endpoint conversations, detects repeated flows with low-variance reconnect intervals, reports outbound fan-out bursts, and computes weighted PageRank plus weak-component and reciprocal-link structure for the directed host graph.

## Library

```rust
use std::io::Cursor;
use traceveil::{analyze_reader, AnalyzerConfig};

let capture = br#"{"timestamp_ms":1,"src_ip":"192.0.2.1","src_port":40000,"dst_ip":"198.51.100.2","dst_port":443,"protocol":"TCP","bytes":512}"#;
let analysis = analyze_reader(Cursor::new(capture), &AnalyzerConfig::default())?;
assert_eq!(analysis.total_events, 1);
# Ok::<(), anyhow::Error>(())
```

## Design

The flow-key, expiry-heap, counter and determinism invariants are documented in [Engine internals](docs/ENGINE.md).


The analyzer keeps active flow state in memory while reading records incrementally. Completed sessions are finalized as their inactivity window expires. Results are sorted by session start time before serialization, making output stable for identical ordered input. Capture, session, and edge counters use checked arithmetic and return an error on overflow; derived graph and insight rollups use saturating arithmetic to avoid wraparound.

The core API accepts any `BufRead`, supporting files, standard input, buffered sockets and in-memory test fixtures. IP literals are canonicalized before flow matching, protocol identifiers are normalized, and a generation-tagged expiry heap closes idle flows globally as the timestamp watermark advances.
