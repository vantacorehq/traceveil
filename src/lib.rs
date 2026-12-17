//! Streaming analysis of bidirectional network flow records.

pub mod insights;
pub use insights::Insights;

use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    pub timestamp_ms: i64,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub bytes: u64,
    #[serde(default = "one")]
    pub packets: u64,
    #[serde(default)]
    pub flags: Vec<String>,
}

fn one() -> u64 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct FlowKey {
    protocol: String,
    low: Endpoint,
    high: Endpoint,
}

impl FlowKey {
    fn from_event(event: &Event) -> (Self, bool) {
        let src = Endpoint {
            ip: IpAddr::from_str(&event.src_ip)
                .expect("validated source IP")
                .to_string(),
            port: event.src_port,
        };
        let dst = Endpoint {
            ip: IpAddr::from_str(&event.dst_ip)
                .expect("validated destination IP")
                .to_string(),
            port: event.dst_port,
        };
        if src <= dst {
            (
                Self {
                    protocol: event.protocol.trim().to_ascii_uppercase(),
                    low: src,
                    high: dst,
                },
                true,
            )
        } else {
            (
                Self {
                    protocol: event.protocol.trim().to_ascii_uppercase(),
                    low: dst,
                    high: src,
                },
                false,
            )
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub protocol: String,
    pub endpoint_a: Endpoint,
    pub endpoint_b: Endpoint,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub event_count: u64,
    pub packets: u64,
    pub bytes: u64,
    pub a_to_b_packets: u64,
    pub b_to_a_packets: u64,
    pub a_to_b_bytes: u64,
    pub b_to_a_bytes: u64,
    pub flags: BTreeSet<String>,
}

impl Session {
    fn new(key: &FlowKey, event: &Event, a_to_b: bool) -> anyhow::Result<Self> {
        let mut session = Self {
            protocol: key.protocol.clone(),
            endpoint_a: key.low.clone(),
            endpoint_b: key.high.clone(),
            started_at_ms: event.timestamp_ms,
            ended_at_ms: event.timestamp_ms,
            event_count: 0,
            packets: 0,
            bytes: 0,
            a_to_b_packets: 0,
            b_to_a_packets: 0,
            a_to_b_bytes: 0,
            b_to_a_bytes: 0,
            flags: BTreeSet::new(),
        };
        session.add(event, a_to_b)?;
        Ok(session)
    }

    fn add(&mut self, event: &Event, a_to_b: bool) -> anyhow::Result<()> {
        self.started_at_ms = self.started_at_ms.min(event.timestamp_ms);
        self.ended_at_ms = self.ended_at_ms.max(event.timestamp_ms);
        self.event_count = self
            .event_count
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("session event counter overflow"))?;
        self.packets = self
            .packets
            .checked_add(event.packets)
            .ok_or_else(|| anyhow::anyhow!("session packet counter overflow"))?;
        self.bytes = self
            .bytes
            .checked_add(event.bytes)
            .ok_or_else(|| anyhow::anyhow!("session byte counter overflow"))?;
        if a_to_b {
            self.a_to_b_packets = self
                .a_to_b_packets
                .checked_add(event.packets)
                .ok_or_else(|| anyhow::anyhow!("forward packet counter overflow"))?;
            self.a_to_b_bytes = self
                .a_to_b_bytes
                .checked_add(event.bytes)
                .ok_or_else(|| anyhow::anyhow!("forward byte counter overflow"))?;
        } else {
            self.b_to_a_packets = self
                .b_to_a_packets
                .checked_add(event.packets)
                .ok_or_else(|| anyhow::anyhow!("reverse packet counter overflow"))?;
            self.b_to_a_bytes = self
                .b_to_a_bytes
                .checked_add(event.bytes)
                .ok_or_else(|| anyhow::anyhow!("reverse byte counter overflow"))?;
        }
        self.flags
            .extend(event.flags.iter().map(|f| f.to_ascii_uppercase()));
        Ok(())
    }

    pub fn duration_ms(&self) -> i64 {
        self.ended_at_ms.saturating_sub(self.started_at_ms)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub kind: String,
    pub severity: String,
    pub started_at_ms: i64,
    pub protocol: String,
    pub endpoint_a: Endpoint,
    pub endpoint_b: Endpoint,
    pub observed: u64,
    pub threshold: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostEdge {
    pub source: String,
    pub target: String,
    pub protocol: String,
    pub sessions: u64,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub sessions: Vec<Session>,
    pub anomalies: Vec<Anomaly>,
    pub edges: Vec<HostEdge>,
    pub total_events: u64,
    pub total_bytes: u64,
    pub total_packets: u64,
    pub metrics: CaptureMetrics,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CaptureMetrics {
    pub peak_active_flows: usize,
    pub idle_expired_flows: u64,
    pub expiry_heap_peak_entries: usize,
    pub expiry_heap_compactions: u64,
}

#[derive(Debug, Clone)]
pub struct AnalyzerConfig {
    pub idle_timeout_ms: i64,
    pub burst_bytes: u64,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            idle_timeout_ms: 30_000,
            burst_bytes: 1_000_000,
        }
    }
}

#[derive(Default)]
struct Totals {
    sessions: u64,
    bytes: u64,
    packets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StreamingAnalysis {
    pub total_events: u64,
    pub total_bytes: u64,
    pub total_packets: u64,
    pub sessions: u64,
    pub anomaly_count: u64,
    pub anomaly_samples: Vec<Anomaly>,
    pub edges: Vec<HostEdge>,
    pub metrics: CaptureMetrics,
    pub graph: insights::GraphAnalytics,
    pub periodic_flows: Vec<insights::PeriodicFlowInsight>,
}

#[derive(Debug, Default)]
struct EngineTotals {
    total_events: u64,
    total_bytes: u64,
    total_packets: u64,
    peak_active_flows: usize,
    idle_expired_flows: u64,
    expiry_heap_peak_entries: usize,
    expiry_heap_compactions: u64,
}

fn insert_anomaly_sample(samples: &mut Vec<Anomaly>, anomaly: Anomaly, limit: usize) {
    if limit == 0 {
        return;
    }
    let order = |left: &Anomaly, right: &Anomaly| {
        left.started_at_ms
            .cmp(&right.started_at_ms)
            .then_with(|| left.endpoint_a.cmp(&right.endpoint_a))
            .then_with(|| left.endpoint_b.cmp(&right.endpoint_b))
            .then_with(|| left.protocol.cmp(&right.protocol))
            .then_with(|| left.observed.cmp(&right.observed))
    };
    if samples.len() < limit {
        samples.push(anomaly);
    } else if samples
        .last()
        .is_some_and(|last| order(&anomaly, last).is_lt())
    {
        samples.pop();
        samples.push(anomaly);
    }
    samples.sort_by(order);
}

fn aggregate_session(
    session: &Session,
    burst_bytes: u64,
    anomalies: &mut Vec<Anomaly>,
    anomaly_count: &mut u64,
    edge_totals: &mut BTreeMap<(String, String, String), Totals>,
    sample_limit: usize,
) -> anyhow::Result<()> {
    if session.bytes >= burst_bytes {
        *anomaly_count = anomaly_count
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("anomaly counter overflow"))?;
        let anomaly = Anomaly {
            kind: "high-volume-session".into(),
            severity: (if session.bytes >= burst_bytes.saturating_mul(10) {
                "high"
            } else {
                "medium"
            })
            .into(),
            started_at_ms: session.started_at_ms,
            protocol: session.protocol.clone(),
            endpoint_a: session.endpoint_a.clone(),
            endpoint_b: session.endpoint_b.clone(),
            observed: session.bytes,
            threshold: burst_bytes,
        };
        insert_anomaly_sample(anomalies, anomaly, sample_limit);
    }
    if session.a_to_b_packets > 0 {
        let totals = edge_totals
            .entry((
                session.endpoint_a.ip.clone(),
                session.endpoint_b.ip.clone(),
                session.protocol.clone(),
            ))
            .or_default();
        totals.sessions = totals
            .sessions
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("edge session counter overflow"))?;
        totals.bytes = totals
            .bytes
            .checked_add(session.a_to_b_bytes)
            .ok_or_else(|| anyhow::anyhow!("edge byte counter overflow"))?;
        totals.packets = totals
            .packets
            .checked_add(session.a_to_b_packets)
            .ok_or_else(|| anyhow::anyhow!("edge packet counter overflow"))?;
    }
    if session.b_to_a_packets > 0 {
        let totals = edge_totals
            .entry((
                session.endpoint_b.ip.clone(),
                session.endpoint_a.ip.clone(),
                session.protocol.clone(),
            ))
            .or_default();
        totals.sessions = totals
            .sessions
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("edge session counter overflow"))?;
        totals.bytes = totals
            .bytes
            .checked_add(session.b_to_a_bytes)
            .ok_or_else(|| anyhow::anyhow!("edge byte counter overflow"))?;
        totals.packets = totals
            .packets
            .checked_add(session.b_to_a_packets)
            .ok_or_else(|| anyhow::anyhow!("edge packet counter overflow"))?;
    }
    Ok(())
}

const MAX_EVENT_LINE_BYTES: usize = 1_048_576;

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> io::Result<bool> {
    buffer.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(!buffer.is_empty());
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let chunk_len = newline.map_or(available.len(), |index| index + 1);
        if buffer.len().saturating_add(chunk_len) > MAX_EVENT_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("event record exceeds the {MAX_EVENT_LINE_BYTES}-byte limit"),
            ));
        }
        buffer.extend_from_slice(&available[..chunk_len]);
        reader.consume(chunk_len);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

fn process_reader<R, F>(
    mut reader: R,
    config: &AnalyzerConfig,
    mut on_session: F,
) -> anyhow::Result<EngineTotals>
where
    R: BufRead,
    F: FnMut(Session) -> anyhow::Result<()>,
{
    anyhow::ensure!(
        config.idle_timeout_ms >= 0,
        "idle timeout must be non-negative"
    );
    anyhow::ensure!(config.burst_bytes > 0, "burst threshold must be positive");

    let mut active: HashMap<Arc<FlowKey>, (Session, u64)> = HashMap::new();
    let mut expiry: BinaryHeap<Reverse<(i128, u64, Arc<FlowKey>)>> = BinaryHeap::new();
    let mut generation = 0u64;
    let mut totals = EngineTotals::default();
    let mut previous_timestamp = None;

    let mut line_buffer = Vec::new();
    let mut line_number = 0usize;
    loop {
        let has_line = read_bounded_line(&mut reader, &mut line_buffer)
            .map_err(|error| anyhow::anyhow!("line {}: {error}", line_number + 1))?;
        if !has_line {
            break;
        }
        line_number += 1;
        if line_buffer.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let event: Event = serde_json::from_slice(&line_buffer)
            .map_err(|error| anyhow::anyhow!("line {line_number}: {error}"))?;
        validate_event(&event, line_number)?;
        if let Some(previous) = previous_timestamp {
            anyhow::ensure!(
                event.timestamp_ms >= previous,
                "line {}: events must be ordered by non-decreasing timestamp",
                line_number
            );
        }
        previous_timestamp = Some(event.timestamp_ms);
        let (key, a_to_b) = FlowKey::from_event(&event);
        let key = Arc::new(key);

        totals.total_events = totals
            .total_events
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("capture event counter overflow"))?;
        totals.total_bytes = totals
            .total_bytes
            .checked_add(event.bytes)
            .ok_or_else(|| anyhow::anyhow!("capture byte counter overflow"))?;
        totals.total_packets = totals
            .total_packets
            .checked_add(event.packets)
            .ok_or_else(|| anyhow::anyhow!("capture packet counter overflow"))?;

        let watermark = i128::from(event.timestamp_ms);
        while let Some(Reverse((deadline, token, expired_key))) = expiry.peek().cloned() {
            if deadline > watermark {
                break;
            }
            expiry.pop();
            if active
                .get(&expired_key)
                .is_some_and(|(_, current)| *current == token)
            {
                if let Some((session, _)) = active.remove(&expired_key) {
                    on_session(session)?;
                    totals.idle_expired_flows = totals
                        .idle_expired_flows
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("idle-expired flow counter overflow"))?;
                }
            }
        }

        generation = generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("flow generation counter exhausted"))?;
        let token = generation;
        if let Some((session, current_token)) = active.get_mut(&key) {
            session.add(&event, a_to_b)?;
            *current_token = token;
        } else {
            active.insert(key.clone(), (Session::new(&key, &event, a_to_b)?, token));
        }
        let ended_at_ms = active
            .get(&key)
            .map(|(session, _)| session.ended_at_ms)
            .ok_or_else(|| anyhow::anyhow!("active flow disappeared during event update"))?;
        let deadline = i128::from(ended_at_ms) + i128::from(config.idle_timeout_ms) + 1;
        expiry.push(Reverse((deadline, token, key.clone())));
        totals.expiry_heap_peak_entries = totals.expiry_heap_peak_entries.max(expiry.len());
        totals.peak_active_flows = totals.peak_active_flows.max(active.len());

        if expiry.len() > active.len().saturating_mul(4).saturating_add(1024) {
            totals.expiry_heap_compactions = totals.expiry_heap_compactions.saturating_add(1);
            expiry.clear();
            for (flow_key, (session, current_token)) in &active {
                let deadline =
                    i128::from(session.ended_at_ms) + i128::from(config.idle_timeout_ms) + 1;
                expiry.push(Reverse((deadline, *current_token, flow_key.clone())));
            }
        }
    }

    for (session, _) in active.into_values() {
        on_session(session)?;
    }
    Ok(totals)
}

fn finish_edges(edge_totals: BTreeMap<(String, String, String), Totals>) -> Vec<HostEdge> {
    edge_totals
        .into_iter()
        .map(|((source, target, protocol), totals)| HostEdge {
            source,
            target,
            protocol,
            sessions: totals.sessions,
            bytes: totals.bytes,
            packets: totals.packets,
        })
        .collect()
}

/// Reconstruct all sessions and retain the complete session history in the returned analysis.
pub fn analyze_reader<R: BufRead>(reader: R, config: &AnalyzerConfig) -> anyhow::Result<Analysis> {
    let mut sessions = Vec::new();
    let totals = process_reader(reader, config, |session| {
        sessions.push(session);
        Ok(())
    })?;
    sessions.sort_by(|a, b| {
        a.started_at_ms
            .cmp(&b.started_at_ms)
            .then_with(|| a.endpoint_a.cmp(&b.endpoint_a))
            .then_with(|| a.endpoint_b.cmp(&b.endpoint_b))
    });

    let mut anomalies = Vec::new();
    let mut anomaly_count = 0;
    let mut edge_totals = BTreeMap::new();
    for session in &sessions {
        aggregate_session(
            session,
            config.burst_bytes,
            &mut anomalies,
            &mut anomaly_count,
            &mut edge_totals,
            usize::MAX,
        )?;
    }
    anomalies.sort_by_key(|anomaly| anomaly.started_at_ms);
    Ok(Analysis {
        sessions,
        anomalies,
        edges: finish_edges(edge_totals),
        total_events: totals.total_events,
        total_bytes: totals.total_bytes,
        total_packets: totals.total_packets,
        metrics: CaptureMetrics {
            peak_active_flows: totals.peak_active_flows,
            idle_expired_flows: totals.idle_expired_flows,
            expiry_heap_peak_entries: totals.expiry_heap_peak_entries,
            expiry_heap_compactions: totals.expiry_heap_compactions,
        },
    })
}

#[derive(Default)]
struct PeriodicAccumulator {
    sessions: usize,
    last_started_at_ms: Option<i64>,
    interval_mean_ms: f64,
    interval_m2: f64,
}

impl PeriodicAccumulator {
    fn observe(&mut self, started_at_ms: i64) -> anyhow::Result<()> {
        if let Some(previous) = self.last_started_at_ms {
            let interval = started_at_ms
                .checked_sub(previous)
                .ok_or_else(|| anyhow::anyhow!("session start order regressed for a flow"))?
                as f64;
            let next_sessions = self
                .sessions
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("periodic session counter exhausted"))?;
            let interval_count = next_sessions - 1;
            let delta = interval - self.interval_mean_ms;
            self.interval_mean_ms += delta / interval_count as f64;
            self.interval_m2 += delta * (interval - self.interval_mean_ms);
            self.sessions = next_sessions;
        } else {
            self.sessions = 1;
        }
        self.last_started_at_ms = Some(started_at_ms);
        Ok(())
    }

    fn finish(
        &self,
        endpoint_a: Endpoint,
        endpoint_b: Endpoint,
        protocol: String,
    ) -> Option<insights::PeriodicFlowInsight> {
        let interval_count = self.sessions.saturating_sub(1);
        if self.sessions < insights::MIN_PERIODIC_SESSIONS
            || interval_count == 0
            || self.interval_mean_ms <= 0.0
        {
            return None;
        }
        let variance = self.interval_m2 / interval_count as f64;
        let coefficient_of_variation = variance.sqrt() / self.interval_mean_ms;
        (coefficient_of_variation <= insights::MAX_PERIODIC_INTERVAL_CV).then_some(
            insights::PeriodicFlowInsight {
                endpoint_a,
                endpoint_b,
                protocol,
                sessions: self.sessions,
                mean_interval_ms: self.interval_mean_ms,
                coefficient_of_variation,
            },
        )
    }
}

/// Analyze a capture without retaining completed sessions or an unbounded anomaly list.
/// Memory is proportional to active flows, distinct graph edges, distinct flow keys tracked for periodicity, graph nodes and a fixed 100-anomaly sample.
pub fn analyze_reader_streaming<R: BufRead>(
    reader: R,
    config: &AnalyzerConfig,
) -> anyhow::Result<StreamingAnalysis> {
    const ANOMALY_SAMPLE_LIMIT: usize = 100;
    let mut anomaly_samples = Vec::with_capacity(ANOMALY_SAMPLE_LIMIT);
    let mut anomaly_count = 0u64;
    let mut edge_totals = BTreeMap::new();
    let mut sessions = 0u64;
    let mut periodic = BTreeMap::<(Endpoint, Endpoint, String), PeriodicAccumulator>::new();
    let totals = process_reader(reader, config, |session| {
        sessions = sessions
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("session counter overflow"))?;
        let flow_key = (
            session.endpoint_a.clone(),
            session.endpoint_b.clone(),
            session.protocol.clone(),
        );
        periodic
            .entry(flow_key)
            .or_default()
            .observe(session.started_at_ms)?;
        aggregate_session(
            &session,
            config.burst_bytes,
            &mut anomaly_samples,
            &mut anomaly_count,
            &mut edge_totals,
            ANOMALY_SAMPLE_LIMIT,
        )?;
        Ok(())
    })?;
    anomaly_samples.sort_by_key(|anomaly| anomaly.started_at_ms);
    let edges = finish_edges(edge_totals);
    let graph = insights::GraphAnalytics::from_edges(&edges);
    let mut periodic_flows: Vec<_> = periodic
        .into_iter()
        .filter_map(|((endpoint_a, endpoint_b, protocol), stats)| {
            stats.finish(endpoint_a, endpoint_b, protocol)
        })
        .collect();
    periodic_flows.sort_by(|left, right| {
        left.coefficient_of_variation
            .total_cmp(&right.coefficient_of_variation)
            .then_with(|| left.endpoint_a.cmp(&right.endpoint_a))
            .then_with(|| left.endpoint_b.cmp(&right.endpoint_b))
            .then_with(|| left.protocol.cmp(&right.protocol))
    });
    Ok(StreamingAnalysis {
        total_events: totals.total_events,
        total_bytes: totals.total_bytes,
        total_packets: totals.total_packets,
        sessions,
        anomaly_count,
        anomaly_samples,
        edges,
        metrics: CaptureMetrics {
            peak_active_flows: totals.peak_active_flows,
            idle_expired_flows: totals.idle_expired_flows,
            expiry_heap_peak_entries: totals.expiry_heap_peak_entries,
            expiry_heap_compactions: totals.expiry_heap_compactions,
        },
        graph,
        periodic_flows,
    })
}

fn validate_event(event: &Event, line: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        event.timestamp_ms >= 0,
        "line {line}: timestamp_ms must be non-negative"
    );
    anyhow::ensure!(
        IpAddr::from_str(&event.src_ip).is_ok(),
        "line {line}: invalid src_ip"
    );
    anyhow::ensure!(
        IpAddr::from_str(&event.dst_ip).is_ok(),
        "line {line}: invalid dst_ip"
    );
    anyhow::ensure!(
        !event.protocol.trim().is_empty(),
        "line {line}: protocol must not be empty"
    );
    anyhow::ensure!(
        !event.protocol.chars().any(char::is_control),
        "line {line}: protocol must not contain control characters"
    );
    anyhow::ensure!(event.packets > 0, "line {line}: packets must be positive");
    Ok(())
}

/// Write one CSV row per reconstructed session, ordered by session start time.
pub fn write_timeline_csv<W: Write>(analysis: &Analysis, mut writer: W) -> anyhow::Result<()> {
    writeln!(writer, "started_at_ms,ended_at_ms,duration_ms,protocol,endpoint_a,endpoint_b,events,packets,bytes,a_to_b_bytes,b_to_a_bytes")?;
    for session in &analysis.sessions {
        writeln!(
            writer,
            "{},{},{},{},{},{},{},{},{},{},{}",
            session.started_at_ms,
            session.ended_at_ms,
            session.duration_ms(),
            csv_escape(&session.protocol),
            csv_escape(&format!(
                "{}:{}",
                session.endpoint_a.ip, session.endpoint_a.port
            )),
            csv_escape(&format!(
                "{}:{}",
                session.endpoint_b.ip, session.endpoint_b.port
            )),
            session.event_count,
            session.packets,
            session.bytes,
            session.a_to_b_bytes,
            session.b_to_a_bytes
        )?;
    }
    writer.flush()?;
    Ok(())
}

fn escape_json_for_script(json: &str) -> String {
    json.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Write a self-contained, interactive canvas view of the directed host graph.
pub fn write_interactive_html<W: Write>(analysis: &Analysis, mut writer: W) -> anyhow::Result<()> {
    let mut nodes = BTreeSet::new();
    for edge in &analysis.edges {
        nodes.insert(edge.source.clone());
        nodes.insert(edge.target.clone());
    }
    let payload = serde_json::json!({
        "nodes": nodes.into_iter().collect::<Vec<_>>(),
        "edges": &analysis.edges,
        "sessions": analysis.sessions.len(),
        "events": analysis.total_events,
    });
    let encoded = escape_json_for_script(&serde_json::to_string(&payload)?);
    let mut html = String::from(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Traceveil · Flow Graph</title>
<style>
:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,sans-serif;background:#080d16;color:#e7edf7}
*{box-sizing:border-box}body{margin:0;overflow:hidden}
header{position:absolute;z-index:2;top:20px;left:24px;pointer-events:none}
h1{font-size:18px;letter-spacing:.12em;text-transform:uppercase;margin:0 0 8px}
p{margin:0;color:#91a0b6;font-size:12px}
#stats{display:flex;gap:18px;margin-top:14px;color:#b8c5d8;font-size:12px}
#stats b{color:#fff;font-variant-numeric:tabular-nums}
canvas{display:block;width:100vw;height:100vh;touch-action:none}
#help{position:absolute;right:22px;bottom:18px;color:#7f8da3;font-size:11px;pointer-events:none}
</style>
</head>
<body>
<header><h1>TRACEVEIL / FLOW GRAPH</h1><p>Directed host communication · select a node to isolate its neighborhood</p>
<div id="stats"><span><b id="nodes">0</b> HOSTS</span><span><b id="edges">0</b> DIRECTIONS</span><span><b id="sessions">0</b> SESSIONS</span><span><b id="events">0</b> EVENTS</span></div></header>
<canvas id="graph"></canvas><div id="help">Drag nodes · drag empty space to pan · scroll to zoom · click background to reset selection</div>
<script>
const DATA = __TRACEVEIL_DATA__;
const canvas=document.getElementById("graph"),ctx=canvas.getContext("2d");
document.getElementById("nodes").textContent=DATA.nodes.length;
document.getElementById("edges").textContent=DATA.edges.length;
document.getElementById("sessions").textContent=DATA.sessions;
document.getElementById("events").textContent=DATA.events;
const width=()=>canvas.clientWidth,height=()=>canvas.clientHeight;
let dpr=1,scale=1,pan={x:0,y:0},selected=null,drag=null,moved=false;
const radius=Math.max(170,Math.min(330,DATA.nodes.length*13));
const points=new Map(DATA.nodes.map((name,i)=>{const a=(Math.PI*2*i)/Math.max(1,DATA.nodes.length)-Math.PI/2;return[name,{x:Math.cos(a)*radius,y:Math.sin(a)*radius}]}));
const neighbors=new Map(DATA.nodes.map(n=>[n,new Set()]));
for(const e of DATA.edges){neighbors.get(e.source)?.add(e.target);neighbors.get(e.target)?.add(e.source)}
function resize(){dpr=window.devicePixelRatio||1;canvas.width=Math.round(width()*dpr);canvas.height=Math.round(height()*dpr);draw()}
function screen(p){return{x:width()/2+pan.x+p.x*scale,y:height()/2+pan.y+p.y*scale}}
function draw(){
 ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,width(),height());
 const active=selected?new Set([selected,...(neighbors.get(selected)||[])]):null;
 for(const e of DATA.edges){const a=points.get(e.source),b=points.get(e.target);if(!a||!b)continue;
  const A=screen(a),B=screen(b),hot=!active||(active.has(e.source)&&active.has(e.target));
  ctx.globalAlpha=hot ? 0.72 : 0.10;ctx.strokeStyle="#6384ad";ctx.lineWidth=Math.max(1,Math.min(4,1+Math.log2(1+e.bytes/4096)))*scale;
  ctx.beginPath();ctx.moveTo(A.x,A.y);ctx.lineTo(B.x,B.y);ctx.stroke();
  if(hot){const angle=Math.atan2(B.y-A.y,B.x-A.x),x=B.x-Math.cos(angle)*13*scale,y=B.y-Math.sin(angle)*13*scale;
   ctx.fillStyle="#8caed8";ctx.beginPath();ctx.moveTo(x,y);ctx.lineTo(x-7*scale*Math.cos(angle-.45),y-7*scale*Math.sin(angle-.45));ctx.lineTo(x-7*scale*Math.cos(angle+.45),y-7*scale*Math.sin(angle+.45));ctx.closePath();ctx.fill()}
 }
 for(const [name,p] of points){const P=screen(p),hot=!active||active.has(name),isSelected=name===selected;
  ctx.globalAlpha=hot?1:.18;ctx.fillStyle=isSelected?"#f0b45d":"#6da8e8";ctx.beginPath();ctx.arc(P.x,P.y,isSelected?8:5.5,0,Math.PI*2);ctx.fill();
  ctx.strokeStyle=isSelected?"#ffe0a8":"#b7d5f8";ctx.lineWidth=1;ctx.stroke();
  ctx.fillStyle=hot?"#dce8f7":"#65748a";ctx.font="12px ui-monospace,monospace";ctx.textAlign="center";ctx.fillText(name,P.x,P.y-13);
 }
 ctx.globalAlpha=1;
}
function hit(x,y){let best=null,dist=18;for(const [name,p] of points){const P=screen(p),d=Math.hypot(P.x-x,P.y-y);if(d<dist){best=name;dist=d}}return best}
canvas.addEventListener("pointerdown",e=>{canvas.setPointerCapture(e.pointerId);const node=hit(e.clientX,e.clientY);drag=node?{type:"node",name:node,lastX:e.clientX,lastY:e.clientY}:{type:"pan",lastX:e.clientX,lastY:e.clientY};moved=false});
canvas.addEventListener("pointermove",e=>{if(!drag)return;const dx=e.clientX-drag.lastX,dy=e.clientY-drag.lastY;if(Math.abs(dx)+Math.abs(dy)>2)moved=true;
 if(drag.type==="node"){const p=points.get(drag.name);p.x+=dx/scale;p.y+=dy/scale}else{pan.x+=dx;pan.y+=dy}
 drag.lastX=e.clientX;drag.lastY=e.clientY;draw()});
canvas.addEventListener("pointerup",()=>{if(drag?.type==="node"&&!moved)selected=selected===drag.name?null:drag.name;else if(drag?.type==="pan"&&!moved)selected=null;drag=null;draw()});
canvas.addEventListener("pointercancel",()=>{drag=null;moved=false;draw()});
canvas.addEventListener("wheel",e=>{e.preventDefault();scale=Math.max(.25,Math.min(3,scale*(e.deltaY<0?1.1:.9)));draw()},{passive:false});
window.addEventListener("resize",resize);resize();
</script>
</body>
</html>
"##,
    );
    html = html.replace("__TRACEVEIL_DATA__", &encoded);
    writer.write_all(html.as_bytes())?;
    writer.flush()?;
    Ok(())
}

fn csv_escape(value: &str) -> String {
    let formula_prefix = value
        .trim_start_matches(|character: char| character.is_whitespace())
        .chars()
        .next()
        .is_some_and(|character| matches!(character, '=' | '+' | '-' | '@'));
    let safe = if formula_prefix {
        format!("'{}", value)
    } else {
        value.to_owned()
    };

    if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub fn write_graphml<W: Write>(analysis: &Analysis, mut writer: W) -> anyhow::Result<()> {
    let mut nodes = BTreeSet::new();
    for edge in &analysis.edges {
        nodes.insert(edge.source.clone());
        nodes.insert(edge.target.clone());
    }
    writeln!(writer, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>")?;
    writeln!(
        writer,
        "<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">"
    )?;
    writeln!(
        writer,
        "  <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>"
    )?;
    writeln!(
        writer,
        "  <key id=\"protocol\" for=\"edge\" attr.name=\"protocol\" attr.type=\"string\"/>"
    )?;
    writeln!(
        writer,
        "  <key id=\"sessions\" for=\"edge\" attr.name=\"sessions\" attr.type=\"long\"/>"
    )?;
    writeln!(
        writer,
        "  <key id=\"bytes\" for=\"edge\" attr.name=\"bytes\" attr.type=\"long\"/>"
    )?;
    writeln!(
        writer,
        "  <graph id=\"traceveil\" edgedefault=\"directed\">"
    )?;
    let ids: BTreeMap<String, String> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.clone(), format!("n{i}")))
        .collect();
    for (node, id) in &ids {
        writeln!(
            writer,
            "    <node id=\"{id}\"><data key=\"label\">{}</data></node>",
            xml_escape(node)
        )?;
    }
    for (index, edge) in analysis.edges.iter().enumerate() {
        writeln!(
            writer,
            "    <edge id=\"e{index}\" source=\"{}\" target=\"{}\">",
            ids[&edge.source], ids[&edge.target]
        )?;
        writeln!(
            writer,
            "      <data key=\"protocol\">{}</data>",
            xml_escape(&edge.protocol)
        )?;
        writeln!(
            writer,
            "      <data key=\"sessions\">{}</data>",
            edge.sessions
        )?;
        writeln!(writer, "      <data key=\"bytes\">{}</data>", edge.bytes)?;
        writeln!(writer, "    </edge>")?;
    }
    writeln!(writer, "  </graph>")?;
    writeln!(writer, "</graphml>")?;
    writer.flush()?;
    Ok(())
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn config() -> AnalyzerConfig {
        AnalyzerConfig {
            idle_timeout_ms: 1_000,
            burst_bytes: 500,
        }
    }

    #[test]
    fn html_script_payload_escapes_script_terminators_and_line_separators() {
        let hostile = serde_json::json!({
            "value": "</script>\u{2028}\u{2029}<script>alert(1)</script>"
        });
        let encoded = escape_json_for_script(&serde_json::to_string(&hostile).unwrap());
        assert!(encoded.contains("\\u003c/script\\u003e"));
        assert!(encoded.contains("\\u2028"));
        assert!(encoded.contains("\\u2029"));
        assert!(!encoded.contains("</script>"));
        assert!(!encoded.contains('\u{2028}'));
        assert!(!encoded.contains('\u{2029}'));
    }

    #[test]
    fn capture_byte_overflow_is_rejected_across_distinct_flows() {
        let input = concat!(
            r#"{"timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"tcp","bytes":18446744073709551615}"#,
            "\n",
            r#"{"timestamp_ms":2,"src_ip":"10.0.0.3","src_port":3,"dst_ip":"10.0.0.4","dst_port":4,"protocol":"tcp","bytes":1}"#
        );
        let error = analyze_reader(Cursor::new(input), &config()).unwrap_err();
        assert!(error.to_string().contains("capture byte counter overflow"));
    }

    #[test]
    fn protocol_normalization_is_direction_independent() {
        let input = concat!(
            r#"{ "timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1000,"dst_ip":"10.0.0.2","dst_port":443,"protocol":"TCP","bytes":10 }"#,
            "\n",
            r#"{ "timestamp_ms":2,"src_ip":"10.0.0.2","src_port":443,"dst_ip":"10.0.0.1","dst_port":1000,"protocol":" tcp ","bytes":20 }"#
        );
        let result = analyze_reader(Cursor::new(input), &config()).unwrap();
        assert_eq!(result.sessions.len(), 1);
        assert_eq!(result.sessions[0].protocol, "TCP");
        assert_eq!(result.sessions[0].bytes, 30);
    }

    #[test]
    fn csv_neutralizes_formulas_after_leading_whitespace() {
        assert_eq!(csv_escape("  =SUM(1,1)"), r#""'  =SUM(1,1)""#);
        assert_eq!(csv_escape("\t@command"), "'\t@command");
    }

    #[test]
    fn merges_both_directions_into_one_session() {
        let input = concat!(
            "{\"timestamp_ms\":100,\"src_ip\":\"10.0.0.1\",\"src_port\":4000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"tcp\",\"bytes\":120}\n",
            "{\"timestamp_ms\":150,\"src_ip\":\"10.0.0.2\",\"src_port\":443,\"dst_ip\":\"10.0.0.1\",\"dst_port\":4000,\"protocol\":\"TCP\",\"bytes\":80}\n"
        );
        let result = analyze_reader(Cursor::new(input), &config()).unwrap();
        assert_eq!(result.sessions.len(), 1);
        let session = &result.sessions[0];
        assert_eq!(session.bytes, 200);
        assert_eq!(session.a_to_b_bytes, 120);
        assert_eq!(session.b_to_a_bytes, 80);
        assert_eq!(session.event_count, 2);
    }

    #[test]
    fn idle_timeout_starts_a_new_session() {
        let input = concat!(
            "{\"timestamp_ms\":100,\"src_ip\":\"10.0.0.1\",\"src_port\":1,\"dst_ip\":\"10.0.0.2\",\"dst_port\":2,\"protocol\":\"udp\",\"bytes\":10}\n",
            "{\"timestamp_ms\":1200,\"src_ip\":\"10.0.0.1\",\"src_port\":1,\"dst_ip\":\"10.0.0.2\",\"dst_port\":2,\"protocol\":\"udp\",\"bytes\":20}\n"
        );
        let result = analyze_reader(Cursor::new(input), &config()).unwrap();
        assert_eq!(result.sessions.len(), 2);
        assert_eq!(result.total_bytes, 30);
    }

    #[test]
    fn detects_high_volume_sessions() {
        let input = "{\"timestamp_ms\":1,\"src_ip\":\"192.0.2.1\",\"src_port\":10,\"dst_ip\":\"198.51.100.2\",\"dst_port\":20,\"protocol\":\"tcp\",\"bytes\":5000}\n";
        let result = analyze_reader(Cursor::new(input), &config()).unwrap();
        assert_eq!(result.anomalies.len(), 1);
        assert_eq!(result.anomalies[0].kind, "high-volume-session");
    }

    #[test]
    fn rejects_out_of_order_events() {
        let input = concat!(
            r#"{"timestamp_ms":20,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"tcp","bytes":1}"#,
            "\n",
            r#"{"timestamp_ms":10,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"tcp","bytes":1}"#
        );
        let error = analyze_reader(Cursor::new(input), &config()).unwrap_err();
        assert!(error.to_string().contains("non-decreasing timestamp"));
    }

    #[test]
    fn aggregates_a_large_deterministic_capture_without_losing_counters() {
        let mut input = String::new();
        let mut expected_bytes = 0u64;
        for index in 0..10_000u64 {
            let host = 1 + index % 100;
            let bytes = index % 97 + 1;
            expected_bytes += bytes;
            input.push_str(&format!(
                r#"{{"timestamp_ms":{},"src_ip":"10.0.0.{}","src_port":{},"dst_ip":"192.0.2.1","dst_port":443,"protocol":"TCP","bytes":{}}}"#,
                index + 1, host, 40_000 + host, bytes
            ));
            input.push('\n');
        }

        let result = analyze_reader(Cursor::new(input), &config()).unwrap();
        assert_eq!(result.total_events, 10_000);
        assert_eq!(result.total_bytes, expected_bytes);
        assert_eq!(result.sessions.len(), 100);
        assert_eq!(
            result.edges.iter().map(|edge| edge.bytes).sum::<u64>(),
            expected_bytes
        );
        assert_eq!(
            result.edges.iter().map(|edge| edge.packets).sum::<u64>(),
            10_000
        );
    }

    #[test]
    fn timeline_csv_reports_directional_session_totals() {
        let input = concat!(
            r#"{"timestamp_ms":100,"src_ip":"10.0.0.1","src_port":4000,"dst_ip":"10.0.0.2","dst_port":443,"protocol":"TCP","bytes":120}"#,
            "\n",
            r#"{"timestamp_ms":150,"src_ip":"10.0.0.2","src_port":443,"dst_ip":"10.0.0.1","dst_port":4000,"protocol":"TCP","bytes":80}"#
        );
        let analysis = analyze_reader(Cursor::new(input), &config()).unwrap();
        let mut csv = Vec::new();
        write_timeline_csv(&analysis, &mut csv).unwrap();
        let csv = String::from_utf8(csv).unwrap();
        assert!(csv.contains("100,150,50,TCP"));
        assert!(csv.contains(",200,120,80"));
    }

    struct FlushFailure;

    impl Write for FlushFailure {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("flush failure"))
        }
    }

    #[test]
    fn timeline_csv_neutralizes_spreadsheet_formulas_in_protocol_fields() {
        let input = r#"{"timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1000,"dst_ip":"10.0.0.2","dst_port":443,"protocol":"=SUM(1,1)","bytes":10}"#;
        let analysis = analyze_reader(Cursor::new(input), &config()).unwrap();
        let mut output = Vec::new();
        write_timeline_csv(&analysis, &mut output).unwrap();
        let csv = String::from_utf8(output).unwrap();
        assert!(csv.contains("\"'=SUM(1,1)\""));
    }

    #[test]
    fn exporters_propagate_flush_failures() {
        let analysis = analyze_reader(Cursor::new(""), &config()).unwrap();
        assert!(write_timeline_csv(&analysis, FlushFailure).is_err());
        assert!(write_interactive_html(&analysis, FlushFailure).is_err());
        assert!(write_graphml(&analysis, FlushFailure).is_err());
    }

    #[test]
    fn graphml_escapes_values_and_emits_edges() {
        let analysis = Analysis {
            sessions: vec![],
            anomalies: vec![],
            total_events: 0,
            total_bytes: 0,
            total_packets: 0,
            metrics: CaptureMetrics::default(),
            edges: vec![HostEdge {
                source: "a&b".into(),
                target: "c".into(),
                protocol: "TCP".into(),
                sessions: 1,
                bytes: 42,
                packets: 1,
            }],
        };
        let mut output = Vec::new();
        write_graphml(&analysis, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("a&amp;b"));
        assert!(text.contains("<edge"));
    }
}

#[cfg(test)]
mod periodic_accumulator_tests {
    use super::PeriodicAccumulator;

    #[test]
    fn periodic_session_counter_overflow_is_reported_without_mutation() {
        let mut accumulator = PeriodicAccumulator {
            sessions: usize::MAX,
            last_started_at_ms: Some(10),
            interval_mean_ms: 100.0,
            interval_m2: 25.0,
        };

        let error = accumulator.observe(110).unwrap_err();

        assert!(error
            .to_string()
            .contains("periodic session counter exhausted"));
        assert_eq!(accumulator.sessions, usize::MAX);
        assert_eq!(accumulator.last_started_at_ms, Some(10));
        assert_eq!(accumulator.interval_mean_ms, 100.0);
        assert_eq!(accumulator.interval_m2, 25.0);
    }
}
