//! Streaming analysis of bidirectional network flow records.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::str::FromStr;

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

fn one() -> u64 { 1 }

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    protocol: String,
    low: Endpoint,
    high: Endpoint,
}

impl FlowKey {
    fn from_event(event: &Event) -> (Self, bool) {
        let src = Endpoint { ip: event.src_ip.clone(), port: event.src_port };
        let dst = Endpoint { ip: event.dst_ip.clone(), port: event.dst_port };
        if src <= dst {
            (Self { protocol: event.protocol.to_ascii_uppercase(), low: src, high: dst }, true)
        } else {
            (Self { protocol: event.protocol.to_ascii_uppercase(), low: dst, high: src }, false)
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
    fn new(key: &FlowKey, event: &Event, a_to_b: bool) -> Self {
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
        session.add(event, a_to_b);
        session
    }

    fn add(&mut self, event: &Event, a_to_b: bool) {
        self.started_at_ms = self.started_at_ms.min(event.timestamp_ms);
        self.ended_at_ms = self.ended_at_ms.max(event.timestamp_ms);
        self.event_count += 1;
        self.packets = self.packets.saturating_add(event.packets);
        self.bytes = self.bytes.saturating_add(event.bytes);
        if a_to_b {
            self.a_to_b_packets = self.a_to_b_packets.saturating_add(event.packets);
            self.a_to_b_bytes = self.a_to_b_bytes.saturating_add(event.bytes);
        } else {
            self.b_to_a_packets = self.b_to_a_packets.saturating_add(event.packets);
            self.b_to_a_bytes = self.b_to_a_bytes.saturating_add(event.bytes);
        }
        self.flags.extend(event.flags.iter().map(|f| f.to_ascii_uppercase()));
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
}

#[derive(Debug, Clone)]
pub struct AnalyzerConfig {
    pub idle_timeout_ms: i64,
    pub burst_bytes: u64,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self { idle_timeout_ms: 30_000, burst_bytes: 1_000_000 }
    }
}

#[derive(Default)]
struct Totals {
    sessions: u64,
    bytes: u64,
    packets: u64,
}

pub fn analyze_reader<R: BufRead>(reader: R, config: &AnalyzerConfig) -> anyhow::Result<Analysis> {
    anyhow::ensure!(config.idle_timeout_ms >= 0, "idle timeout must be non-negative");
    anyhow::ensure!(config.burst_bytes > 0, "burst threshold must be positive");

    let mut active: HashMap<FlowKey, Session> = HashMap::new();
    let mut sessions = Vec::new();
    let mut total_events = 0u64;
    let mut total_bytes = 0u64;
    let mut total_packets = 0u64;
    let mut previous_timestamp = None;

    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() { continue; }
        let event: Event = serde_json::from_str(&line)
            .map_err(|error| anyhow::anyhow!("line {}: {error}", index + 1))?;
        validate_event(&event, index + 1)?;
        if let Some(previous) = previous_timestamp {
            anyhow::ensure!(event.timestamp_ms >= previous, "line {}: events must be ordered by non-decreasing timestamp", index + 1);
        }
        previous_timestamp = Some(event.timestamp_ms);
        let (key, a_to_b) = FlowKey::from_event(&event);

        total_events = total_events.saturating_add(1);
        total_bytes = total_bytes.saturating_add(event.bytes);
        total_packets = total_packets.saturating_add(event.packets);

        let expired = active.get(&key)
            .map(|session| event.timestamp_ms.saturating_sub(session.ended_at_ms) > config.idle_timeout_ms)
            .unwrap_or(false);
        if expired {
            if let Some(previous) = active.remove(&key) { sessions.push(previous); }
        }

        match active.get_mut(&key) {
            Some(session) => session.add(&event, a_to_b),
            None => { active.insert(key.clone(), Session::new(&key, &event, a_to_b)); }
        }
    }

    sessions.extend(active.into_values());
    sessions.sort_by(|a, b| a.started_at_ms.cmp(&b.started_at_ms)
        .then_with(|| a.endpoint_a.cmp(&b.endpoint_a))
        .then_with(|| a.endpoint_b.cmp(&b.endpoint_b)));

    let mut anomalies = Vec::new();
    let mut edge_totals: BTreeMap<(String, String, String), Totals> = BTreeMap::new();
    for session in &sessions {
        if session.bytes >= config.burst_bytes {
            anomalies.push(Anomaly {
                kind: "high-volume-session".into(),
                severity: (if session.bytes >= config.burst_bytes.saturating_mul(10) { "high" } else { "medium" }).into(),
                started_at_ms: session.started_at_ms,
                protocol: session.protocol.clone(),
                endpoint_a: session.endpoint_a.clone(),
                endpoint_b: session.endpoint_b.clone(),
                observed: session.bytes,
                threshold: config.burst_bytes,
            });
        }
        if session.a_to_b_packets > 0 {
            let totals = edge_totals.entry((session.endpoint_a.ip.clone(), session.endpoint_b.ip.clone(), session.protocol.clone())).or_default();
            totals.sessions += 1;
            totals.bytes = totals.bytes.saturating_add(session.a_to_b_bytes);
            totals.packets = totals.packets.saturating_add(session.a_to_b_packets);
        }
        if session.b_to_a_packets > 0 {
            let totals = edge_totals.entry((session.endpoint_b.ip.clone(), session.endpoint_a.ip.clone(), session.protocol.clone())).or_default();
            totals.sessions += 1;
            totals.bytes = totals.bytes.saturating_add(session.b_to_a_bytes);
            totals.packets = totals.packets.saturating_add(session.b_to_a_packets);
        }
    }

    let edges = edge_totals.into_iter().map(|((source, target, protocol), totals)| HostEdge {
        source, target, protocol, sessions: totals.sessions, bytes: totals.bytes, packets: totals.packets,
    }).collect();

    anomalies.sort_by(|a, b| a.started_at_ms.cmp(&b.started_at_ms));
    Ok(Analysis { sessions, anomalies, edges, total_events, total_bytes, total_packets })
}

fn validate_event(event: &Event, line: usize) -> anyhow::Result<()> {
    anyhow::ensure!(event.timestamp_ms >= 0, "line {line}: timestamp_ms must be non-negative");
    anyhow::ensure!(IpAddr::from_str(&event.src_ip).is_ok(), "line {line}: invalid src_ip");
    anyhow::ensure!(IpAddr::from_str(&event.dst_ip).is_ok(), "line {line}: invalid dst_ip");
    anyhow::ensure!(!event.protocol.trim().is_empty(), "line {line}: protocol must not be empty");
    anyhow::ensure!(event.packets > 0, "line {line}: packets must be positive");
    Ok(())
}


/// Write one CSV row per reconstructed session, ordered by session start time.
pub fn write_timeline_csv<W: Write>(analysis: &Analysis, mut writer: W) -> anyhow::Result<()> {
    writeln!(writer, "started_at_ms,ended_at_ms,duration_ms,protocol,endpoint_a,endpoint_b,events,packets,bytes,a_to_b_bytes,b_to_a_bytes")?;
    for session in &analysis.sessions {
        writeln!(writer, "{},{},{},{},{},{},{},{},{},{},{}",
            session.started_at_ms, session.ended_at_ms, session.duration_ms(),
            csv_escape(&session.protocol),
            csv_escape(&format!("{}:{}", session.endpoint_a.ip, session.endpoint_a.port)),
            csv_escape(&format!("{}:{}", session.endpoint_b.ip, session.endpoint_b.port)),
            session.event_count, session.packets, session.bytes,
            session.a_to_b_bytes, session.b_to_a_bytes)?;
    }
    Ok(())
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

pub fn write_graphml<W: Write>(analysis: &Analysis, mut writer: W) -> anyhow::Result<()> {
    let mut nodes = BTreeSet::new();
    for edge in &analysis.edges {
        nodes.insert(edge.source.clone());
        nodes.insert(edge.target.clone());
    }
    writeln!(writer, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>")?;
    writeln!(writer, "<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">")?;
    writeln!(writer, "  <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>")?;
    writeln!(writer, "  <key id=\"protocol\" for=\"edge\" attr.name=\"protocol\" attr.type=\"string\"/>")?;
    writeln!(writer, "  <key id=\"sessions\" for=\"edge\" attr.name=\"sessions\" attr.type=\"long\"/>")?;
    writeln!(writer, "  <key id=\"bytes\" for=\"edge\" attr.name=\"bytes\" attr.type=\"long\"/>")?;
    writeln!(writer, "  <graph id=\"traceveil\" edgedefault=\"directed\">")?;
    let ids: BTreeMap<String, String> = nodes.iter().enumerate()
        .map(|(i, node)| (node.clone(), format!("n{i}"))).collect();
    for (node, id) in &ids {
        writeln!(writer, "    <node id=\"{id}\"><data key=\"label\">{}</data></node>", xml_escape(node))?;
    }
    for (index, edge) in analysis.edges.iter().enumerate() {
        writeln!(writer, "    <edge id=\"e{index}\" source=\"{}\" target=\"{}\">", ids[&edge.source], ids[&edge.target])?;
        writeln!(writer, "      <data key=\"protocol\">{}</data>", xml_escape(&edge.protocol))?;
        writeln!(writer, "      <data key=\"sessions\">{}</data>", edge.sessions)?;
        writeln!(writer, "      <data key=\"bytes\">{}</data>", edge.bytes)?;
        writeln!(writer, "    </edge>")?;
    }
    writeln!(writer, "  </graph>")?;
    writeln!(writer, "</graphml>")?;
    Ok(())
}

fn xml_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn config() -> AnalyzerConfig {
        AnalyzerConfig { idle_timeout_ms: 1_000, burst_bytes: 500 }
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
        assert_eq!(result.edges.iter().map(|edge| edge.bytes).sum::<u64>(), expected_bytes);
        assert_eq!(result.edges.iter().map(|edge| edge.packets).sum::<u64>(), 10_000);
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

    #[test]
    fn graphml_escapes_values_and_emits_edges() {
        let analysis = Analysis {
            sessions: vec![], anomalies: vec![], total_events: 0, total_bytes: 0, total_packets: 0,
            edges: vec![HostEdge { source: "a&b".into(), target: "c".into(), protocol: "TCP".into(), sessions: 1, bytes: 42, packets: 1 }],
        };
        let mut output = Vec::new();
        write_graphml(&analysis, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("a&amp;b"));
        assert!(text.contains("<edge"));
    }
}
