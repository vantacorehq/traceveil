use std::io::Cursor;
use traceveil::{analyze_reader, analyze_reader_streaming, AnalyzerConfig};

#[test]
fn streaming_summary_matches_full_analysis_without_session_history() {
    let mut input = String::new();
    for index in 0..2_000u64 {
        let source = format!("10.0.{}.{}", index / 250, index % 250 + 1);
        let target = format!("192.0.{}.{}", index / 250, index % 250 + 1);
        let event = serde_json::json!({
            "timestamp_ms": index * 2,
            "src_ip": source,
            "src_port": 10_000 + (index % 50) as u16,
            "dst_ip": target,
            "dst_port": 443,
            "protocol": if index % 2 == 0 { "TCP" } else { "UDP" },
            "bytes": 1_500,
            "packets": 2
        });
        input.push_str(&format!("{event}\n"));
    }
    let config = AnalyzerConfig {
        idle_timeout_ms: 0,
        burst_bytes: 1_000,
    };
    let full = analyze_reader(Cursor::new(input.clone()), &config).unwrap();
    let streamed = analyze_reader_streaming(Cursor::new(input), &config).unwrap();

    assert_eq!(streamed.total_events, full.total_events);
    assert_eq!(streamed.total_bytes, full.total_bytes);
    assert_eq!(streamed.total_packets, full.total_packets);
    assert_eq!(streamed.sessions, full.sessions.len() as u64);
    assert_eq!(streamed.anomaly_count, full.anomalies.len() as u64);
    assert_eq!(streamed.edges.len(), full.edges.len());
    assert_eq!(
        streamed
            .edges
            .iter()
            .map(|edge| (
                &edge.source,
                &edge.target,
                &edge.protocol,
                edge.bytes,
                edge.packets,
                edge.sessions
            ))
            .collect::<Vec<_>>(),
        full.edges
            .iter()
            .map(|edge| (
                &edge.source,
                &edge.target,
                &edge.protocol,
                edge.bytes,
                edge.packets,
                edge.sessions
            ))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        streamed.graph.node_count,
        full.edges
            .iter()
            .flat_map(|edge| [&edge.source, &edge.target])
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    );
    assert_eq!(streamed.anomaly_samples.len(), 100);
}

#[test]
fn streaming_summary_rejects_out_of_order_events() {
    let input = concat!(
        "{\"timestamp_ms\":20,\"src_ip\":\"10.0.0.1\",\"src_port\":1,\"dst_ip\":\"10.0.0.2\",\"dst_port\":2,\"protocol\":\"TCP\",\"bytes\":1}\n",
        "{\"timestamp_ms\":19,\"src_ip\":\"10.0.0.1\",\"src_port\":1,\"dst_ip\":\"10.0.0.2\",\"dst_port\":2,\"protocol\":\"TCP\",\"bytes\":1}"
    );
    let result = analyze_reader_streaming(Cursor::new(input), &AnalyzerConfig::default());
    assert!(result.unwrap_err().to_string().contains("non-decreasing"));
}

#[test]
fn streaming_anomaly_samples_are_deterministic_when_flows_finish_at_eof() {
    let mut input = String::new();
    for index in 1..=150u16 {
        let event = serde_json::json!({
            "timestamp_ms": 10,
            "src_ip": format!("10.0.0.{index}"),
            "src_port": 10_000 + index,
            "dst_ip": "192.0.2.1",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes": 2_000
        });
        input.push_str(&format!("{event}\n"));
    }
    let config = AnalyzerConfig {
        idle_timeout_ms: 30_000,
        burst_bytes: 1_000,
    };
    let first = analyze_reader_streaming(Cursor::new(input.clone()), &config).unwrap();
    let second = analyze_reader_streaming(Cursor::new(input), &config).unwrap();
    assert_eq!(first.anomaly_count, 150);
    assert_eq!(
        serde_json::to_value(&first.anomaly_samples).unwrap(),
        serde_json::to_value(&second.anomaly_samples).unwrap()
    );
    assert_eq!(first.anomaly_samples.len(), 100);
}

#[test]
fn streaming_periodic_flow_correlation_matches_batch_insights() {
    let mut records = Vec::new();
    for timestamp in [1_000, 2_000, 3_000, 4_000, 5_000, 6_000] {
        records.push((timestamp, "10.0.0.1", "192.0.2.1", 10_001));
    }
    for timestamp in [1_000, 2_000, 3_000, 4_000, 9_000, 14_000] {
        records.push((timestamp, "10.0.0.2", "192.0.2.2", 10_002));
    }
    records.sort_by_key(|record| record.0);
    let input = records
        .into_iter()
        .map(|(timestamp, source, target, port)| {
            format!(
                "{{\"timestamp_ms\":{timestamp},\"src_ip\":\"{source}\",\"src_port\":{port},\"dst_ip\":\"{target}\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":100}}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let config = AnalyzerConfig {
        idle_timeout_ms: 100,
        burst_bytes: u64::MAX,
    };
    let full = analyze_reader(Cursor::new(input.clone()), &config).unwrap();
    let streamed = analyze_reader_streaming(Cursor::new(input), &config).unwrap();
    let batch = traceveil::Insights::from_analysis(&full);
    assert_eq!(
        serde_json::to_value(&streamed.periodic_flows).unwrap(),
        serde_json::to_value(&batch.periodic_flows).unwrap()
    );
    assert_eq!(streamed.periodic_flows.len(), 1);
    assert_eq!(streamed.periodic_flows[0].mean_interval_ms, 1_000.0);
}

#[test]
fn streaming_summary_rejects_oversized_event_records_before_json_parsing() {
    let input = format!("{}\n", " ".repeat(1_048_577));
    let error =
        analyze_reader_streaming(Cursor::new(input), &AnalyzerConfig::default()).unwrap_err();
    assert!(error.to_string().contains("1048576-byte limit"));
}

#[test]
fn full_analysis_rejects_oversized_event_records_before_json_parsing() {
    let input = format!("{}\\n", " ".repeat(1_048_577));
    let error = analyze_reader(Cursor::new(input), &AnalyzerConfig::default()).unwrap_err();
    assert!(error.to_string().contains("1048576-byte limit"));
}
