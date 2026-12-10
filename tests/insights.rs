use std::io::Cursor;
use traceveil::{analyze_reader, AnalyzerConfig, Insights};

#[test]
fn directional_host_and_protocol_rankings_are_consistent() {
    let input = concat!(
        "{\"timestamp_ms\":1,\"src_ip\":\"10.0.0.1\",\"src_port\":1000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"tcp\",\"bytes\":900}\n",
        "{\"timestamp_ms\":2,\"src_ip\":\"10.0.0.2\",\"src_port\":443,\"dst_ip\":\"10.0.0.1\",\"dst_port\":1000,\"protocol\":\"tcp\",\"bytes\":100}\n",
        "{\"timestamp_ms\":3,\"src_ip\":\"10.0.0.3\",\"src_port\":5000,\"dst_ip\":\"10.0.0.1\",\"dst_port\":53,\"protocol\":\"udp\",\"bytes\":50}"
    );
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: 10, burst_bytes: 10_000 },
    ).unwrap();
    let insights = Insights::from_analysis(&analysis);

    assert_eq!(insights.unique_hosts, 3);
    assert_eq!(insights.unique_conversations, 2);
    assert_eq!(insights.top_talkers[0].ip, "10.0.0.1");
    assert_eq!(insights.top_talkers[0].bytes_out, 900);
    assert_eq!(insights.top_talkers[0].bytes_in, 150);
    assert_eq!(insights.protocols[0].protocol, "TCP");
    assert_eq!(insights.protocols[0].bytes, 1_000);
    assert_eq!(insights.busiest_conversations[0].bytes, 1_000);
}

#[test]
fn top_lists_are_bounded_without_losing_exact_cardinality() {
    let mut input = String::new();
    for index in 1..=75 {
        input.push_str(&format!(
            "{{\"timestamp_ms\":{},\"src_ip\":\"10.0.0.{}\",\"src_port\":{},\"dst_ip\":\"192.0.2.1\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":{}}}\n",
            index, index, 10_000 + index, index
        ));
    }
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: 1_000, burst_bytes: u64::MAX },
    ).unwrap();
    let insights = Insights::from_analysis(&analysis);

    assert_eq!(insights.unique_hosts, 76);
    assert_eq!(insights.unique_conversations, 75);
    assert_eq!(insights.top_talkers.len(), 50);
    assert_eq!(insights.busiest_conversations.len(), 50);
}
