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
        &AnalyzerConfig {
            idle_timeout_ms: 10,
            burst_bytes: 10_000,
        },
    )
    .unwrap();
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
        &AnalyzerConfig {
            idle_timeout_ms: 1_000,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();
    let insights = Insights::from_analysis(&analysis);

    assert_eq!(insights.unique_hosts, 76);
    assert_eq!(insights.unique_conversations, 75);
    assert_eq!(insights.top_talkers.len(), 50);
    assert_eq!(insights.busiest_conversations.len(), 50);
}

#[test]
fn detects_regular_reconnects_and_rejects_irregular_intervals() {
    let mut records = Vec::new();
    for timestamp in [1_000, 2_000, 3_000, 4_000, 5_000, 6_000] {
        records.push((timestamp, 1u8));
    }
    for timestamp in [1_000, 2_000, 3_000, 4_000, 9_000, 14_000] {
        records.push((timestamp, 2u8));
    }
    records.sort_unstable();

    let input = records
        .into_iter()
        .map(|(timestamp, flow)| {
            let host = if flow == 1 { "10.0.0.1" } else { "10.0.0.2" };
            let peer = if flow == 1 { "192.0.2.1" } else { "192.0.2.2" };
            format!(
                "{{\"timestamp_ms\":{},\"src_ip\":\"{}\",\"src_port\":{},\"dst_ip\":\"{}\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":100}}",
                timestamp, host, 10_000 + flow as u16, peer
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 100,
            burst_bytes: 10_000,
        },
    )
    .unwrap();
    let insights = Insights::from_analysis(&analysis);

    assert_eq!(analysis.sessions.len(), 12);
    assert_eq!(insights.periodic_flows.len(), 1);
    assert_eq!(insights.periodic_flows[0].endpoint_a.ip, "10.0.0.1");
    assert_eq!(insights.periodic_flows[0].sessions, 6);
    assert_eq!(insights.periodic_flows[0].mean_interval_ms, 1_000.0);
    assert_eq!(insights.periodic_flows[0].coefficient_of_variation, 0.0);

    let mut reordered = analysis.clone();
    reordered.sessions.reverse();
    assert_eq!(
        serde_json::to_value(Insights::from_analysis(&reordered)).unwrap(),
        serde_json::to_value(insights).unwrap()
    );
}

#[test]
fn identifies_outbound_fanout_bursts_and_ignores_small_peer_sets() {
    let mut input = String::new();
    for index in 1..=12 {
        let record = serde_json::json!({
            "timestamp_ms": index * 500, "src_ip": "10.0.0.1",
            "src_port": 20000 + index, "dst_ip": format!("192.0.2.{index}"),
            "dst_port": 443, "protocol": "TCP", "bytes": 100
        });
        input.push_str(&format!("{}\n", record));
    }
    for index in 1..=15 {
        let record = serde_json::json!({
            "timestamp_ms": 7000 + index * 250, "src_ip": "10.0.0.2",
            "src_port": 30000 + index, "dst_ip": format!("198.51.100.{}", (index - 1) % 5 + 1),
            "dst_port": 443, "protocol": "TCP", "bytes": 50
        });
        input.push_str(&format!("{}\n", record));
    }
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 100,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();
    let insights = Insights::from_analysis(&analysis);
    assert_eq!(insights.fanout_bursts.len(), 1);
    let burst = &insights.fanout_bursts[0];
    assert_eq!(burst.host, "10.0.0.1");
    assert_eq!(burst.unique_peers, 10);
    assert_eq!(burst.sessions, 10);
    assert_eq!(burst.bytes_out, 1_000);
    assert_eq!(burst.started_at_ms, 500);
    assert_eq!(burst.ended_at_ms, 5_000);
}

#[test]
fn host_degree_metrics_distinguish_inbound_outbound_and_reciprocal_peers() {
    let input = concat!(
        "{\"timestamp_ms\":1,\"src_ip\":\"10.0.0.1\",\"src_port\":1000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":100}\n",
        "{\"timestamp_ms\":2,\"src_ip\":\"10.0.0.2\",\"src_port\":443,\"dst_ip\":\"10.0.0.1\",\"dst_port\":1000,\"protocol\":\"TCP\",\"bytes\":50}\n",
        "{\"timestamp_ms\":3,\"src_ip\":\"10.0.0.3\",\"src_port\":2000,\"dst_ip\":\"10.0.0.1\",\"dst_port\":53,\"protocol\":\"UDP\",\"bytes\":25}"
    );
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 10,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();
    let insights = Insights::from_analysis(&analysis);
    let host_a = insights
        .top_talkers
        .iter()
        .find(|host| host.ip == "10.0.0.1")
        .unwrap();
    assert_eq!(host_a.unique_peers_in, 2);
    assert_eq!(host_a.unique_peers_out, 1);
    assert_eq!(host_a.reciprocal_peers, 1);

    let host_b = insights
        .top_talkers
        .iter()
        .find(|host| host.ip == "10.0.0.2")
        .unwrap();
    assert_eq!(host_b.unique_peers_in, 1);
    assert_eq!(host_b.unique_peers_out, 1);
    assert_eq!(host_b.reciprocal_peers, 1);
}

#[test]
fn graph_analytics_computes_weighted_pagerank_components_and_reciprocity() {
    let input = concat!(
        "{\"timestamp_ms\":1,\"src_ip\":\"10.0.0.1\",\"src_port\":1000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":100}\n",
        "{\"timestamp_ms\":2,\"src_ip\":\"10.0.0.2\",\"src_port\":443,\"dst_ip\":\"10.0.0.3\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":100}\n",
        "{\"timestamp_ms\":3,\"src_ip\":\"10.0.0.3\",\"src_port\":443,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":900}\n",
        "{\"timestamp_ms\":4,\"src_ip\":\"192.0.2.10\",\"src_port\":9000,\"dst_ip\":\"192.0.2.11\",\"dst_port\":9000,\"protocol\":\"UDP\",\"bytes\":0}"
    );
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 0,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();
    let graph = Insights::from_analysis(&analysis).graph;

    assert_eq!(graph.node_count, 5);
    assert_eq!(graph.directed_edge_count, 4);
    assert_eq!(graph.weak_component_count, 2);
    assert_eq!(graph.reciprocal_pair_count, 1);
    assert_eq!(graph.strongly_connected_component_count, 4);
    assert_eq!(graph.largest_strong_component_size, 2);
    assert!(graph.pagerank_converged);
    assert!(graph
        .nodes
        .windows(2)
        .all(|pair| pair[0].pagerank >= pair[1].pagerank));
    let hub = graph
        .nodes
        .iter()
        .find(|node| node.ip == "10.0.0.2")
        .unwrap();
    assert_eq!(hub.in_degree, 2);
    assert_eq!(hub.out_degree, 1);
    assert_eq!(hub.reciprocal_degree, 1);
    assert_eq!(hub.bytes_in, 1_000);
    assert_eq!(hub.bytes_out, 100);
}

#[test]
fn large_graph_analytics_runs_parallel_path_deterministically() {
    let mut input = String::new();
    for index in 1..=2_500u64 {
        let event = serde_json::json!({
            "timestamp_ms": index,
            "src_ip": format!("10.0.{}.{}", index / 256, index % 256),
            "src_port": 10_000 + index as u16,
            "dst_ip": format!("192.0.{}.{}", index / 256, index % 256),
            "dst_port": 443,
            "protocol": "TCP",
            "bytes": 64
        });
        input.push_str(&format!("{event}\n"));
    }
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 0,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();
    let first = Insights::from_analysis(&analysis).graph;
    let second = Insights::from_analysis(&analysis).graph;
    assert_eq!(first.node_count, 5_000);
    assert_eq!(first.weak_component_count, 2_500);
    assert_eq!(first.strongly_connected_component_count, 5_000);
    assert_eq!(first.largest_strong_component_size, 1);
    assert!(first.pagerank_converged);
    assert_eq!(
        first.parallel_execution,
        std::thread::available_parallelism().is_ok_and(|workers| workers.get() > 1)
    );
    assert_eq!(
        serde_json::to_value(first).unwrap(),
        serde_json::to_value(second).unwrap()
    );
}

#[test]
fn timestamp_analytics_handles_extreme_nonnegative_values() {
    let mut events = Vec::new();
    let periodic_times = [0, 1, i64::MAX - 2, i64::MAX - 1, i64::MAX];
    for timestamp in periodic_times {
        events.push((
            timestamp,
            serde_json::json!({
                "timestamp_ms": timestamp,
                "src_ip": "203.0.113.1",
                "src_port": 41000,
                "dst_ip": "203.0.113.2",
                "dst_port": 443,
                "protocol": "TCP",
                "bytes": 64
            })
            .to_string(),
        ));
    }

    for (base, subnet) in [(0, "192.0.2"), (i64::MAX - 20, "198.51.100")] {
        for peer in 1..=12 {
            let timestamp = base + peer;
            events.push((
                timestamp,
                serde_json::json!({
                    "timestamp_ms": timestamp,
                    "src_ip": "203.0.113.10",
                    "src_port": 42000 + peer as u16,
                    "dst_ip": format!("{subnet}.{peer}"),
                    "dst_port": 443,
                    "protocol": "TCP",
                    "bytes": 100
                })
                .to_string(),
            ));
        }
    }

    events.sort_by_key(|(timestamp, _)| *timestamp);
    let input = events
        .into_iter()
        .map(|(_, event)| event)
        .collect::<Vec<_>>()
        .join("\n");
    let analysis = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 0,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();
    let insights = Insights::from_analysis(&analysis);

    assert_eq!(insights.periodic_flows.len(), 0);
    assert_eq!(insights.fanout_bursts.len(), 2);
    assert!(insights
        .fanout_bursts
        .iter()
        .all(|burst| burst.unique_peers == 10));
}
