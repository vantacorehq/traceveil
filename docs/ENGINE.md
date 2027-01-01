## Event ordering

Input timestamps are Unix epoch milliseconds and must be globally non-decreasing. Equal timestamps are valid. Negative timestamps are rejected. Out-of-order records are rejected instead of silently changing sessionization results.

## Flow identity

A flow key contains a whitespace-trimmed uppercase protocol and two canonical IP-and-port endpoints. Endpoints are sorted into a stable order independent of packet direction. IP literals are parsed and serialized back to canonical form, so equivalent IPv6 spellings match.

## Session boundary

For idle timeout T, a flow remains active while current_timestamp - last_timestamp <= T. It expires at last_timestamp + T + 1. The expiry queue is a min-heap ordered by deadline. Each flow update receives a monotonically increasing generation token; stale heap records cannot close a newer version of the flow.

A hot flow can generate stale expiry entries faster than they expire. The heap is rebuilt from active flows when its size exceeds four times the active-flow count plus 1,024 entries. Capture metrics expose the peak heap length and compaction count. Expiry records share flow keys through `Arc`, avoiding a deep endpoint-string clone on every event.

## Complexity

Let N be input events, A the maximum simultaneously active flows, S completed sessions, and E directed host edges.

- Flow lookup and update: expected O(1) hash-map work.
- Expiry scheduling: O(log A) per event.
- Expiring K sessions: O(K log A).
- Session ordering: O(S log S).
- Directed-edge aggregation: O(S log E) with ordered aggregation.
- Full-analysis session and result storage: O(A + S + E). The `analyze_reader_streaming` API instead retains O(A + E + V + C) state plus a fixed 100-anomaly sample, where C is the number of distinct endpoint-pair/protocol keys tracked for periodic-flow correlation. It does not retain completed session objects or event history; each tracked key has one fixed-size Welford accumulator. `V` is the number of distinct graph hosts and `E` the number of distinct directed host/protocol edges.

Input is read incrementally and the complete input file is never buffered as one string. Completed sessions remain in memory because the current report includes session-level JSON, timeline and insight outputs.

## Counter semantics

Capture totals, session counters and aggregate counters use checked arithmetic and return an error rather than wrapping or silently truncating. Derived graph and insight rollups use saturating arithmetic where a bounded aggregate is preferable to aborting analysis. Expiry deadlines use i128 so adding a timeout near the i64 timestamp boundary cannot overflow.

## Determinism

Flow endpoints are canonicalized, edge and insight maps use ordered keys, and sessions are sorted by start time and endpoints before serialization. Identical ordered input and configuration produce identical report ordering.

## Test coverage

The suite covers bidirectional merge, directional byte accounting, global idle expiry, stale-heap compaction, IPv6 canonicalization, protocol normalization, a deterministic 50,000-event differential corpus, a 10,000-event accounting stress test, CLI exports, three operating systems, strict Clippy and the declared minimum Rust version.

## Behavioral fan-out analysis

Insights groups outbound session activity by source host and orders it by session start time. A sliding 10-second window tracks distinct destination IPs, session count and outbound bytes. A burst is emitted when at least 10 distinct peers occur in the window. The window is then closed before scanning subsequent records, preventing one dense burst from producing a row for every additional session.

This is a traffic-shape indicator, not a verdict: update services, proxies, monitoring agents and distributed applications can legitimately contact many peers. Interpret it alongside protocol, destination, timing and host role. The calculation is deterministic and does not inspect packet payloads. The CLI integration suite exercises the complete JSONL-to-insights export path, including the threshold, host identity and directional byte total.


## Directed host degree

Per-host insights distinguish inbound and outbound peer sets using observed packet direction. `unique_peers_in` counts distinct source IPs that sent packets to the host; `unique_peers_out` counts distinct destination IPs the host sent packets to. `reciprocal_peers` is the intersection of those sets: peers observed in both directions. These are IP-level graph degrees, not transport connection counts; hosts behind NAT and asymmetric capture points can affect interpretation.


## Bounded-memory summary path

The engine has one ordered event-processing core with a session-finalization callback. Event ingestion remains sequential because the global timestamp watermark and per-flow expiry rules are order-dependent. For graphs above 4,096 nodes, PageRank runs on a scoped worker thread while SCC and weak-component analysis execute concurrently on the calling thread. Periodic-flow correlation uses per-flow Welford interval statistics, so it retains a constant-size accumulator per distinct flow key instead of every historical timestamp. The full analysis API collects finalized sessions for timeline and per-session exports. The streaming summary API consumes each finalized session immediately into directional edge totals, anomaly counters and online periodic-flow statistics, retaining only 100 representative anomalies. Its memory use is independent of the number of completed sessions for a fixed topology; active flow state and distinct graph edges still consume memory. The CLI exposes this path as `--stream-summary`, and rejects history-dependent exports in that mode.

## Directed graph algorithms

Host-level directed edges are collapsed across transport protocols for structural analysis. Weighted PageRank uses observed bytes as edge weight (session count is the fallback when byte totals are zero), redistributes dangling-node rank uniformly, and stops on an L1 rank delta threshold or 100 iterations. Weakly connected components use a disjoint-set union structure. Strongly connected components use iterative Kosaraju traversal, avoiding recursion depth failures on large graphs; the export includes component count and largest SCC size. Reciprocal degree counts neighbors for which both directed edges exist. All node ordering and component identifiers are deterministic.
