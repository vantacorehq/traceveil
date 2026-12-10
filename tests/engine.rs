use std::io::Cursor;
use traceveil::{analyze_reader, AnalyzerConfig};

#[test]
fn unrelated_traffic_expires_idle_flows_globally() {
    let input = concat!(
        "{\"timestamp_ms\":1,\"src_ip\":\"10.0.0.1\",\"src_port\":1000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":80,\"protocol\":\"TCP\",\"bytes\":10}\n",
        "{\"timestamp_ms\":2,\"src_ip\":\"10.0.0.3\",\"src_port\":1001,\"dst_ip\":\"10.0.0.4\",\"dst_port\":80,\"protocol\":\"TCP\",\"bytes\":10}\n",
        "{\"timestamp_ms\":20,\"src_ip\":\"10.0.0.5\",\"src_port\":1002,\"dst_ip\":\"10.0.0.6\",\"dst_port\":80,\"protocol\":\"TCP\",\"bytes\":10}\n"
    );
    let result = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: 5, burst_bytes: 1_000 },
    ).unwrap();

    assert_eq!(result.sessions.len(), 3);
    assert_eq!(result.metrics.peak_active_flows, 2);
    assert_eq!(result.metrics.idle_expired_flows, 2);
}

#[test]
fn equivalent_ipv6_spellings_match_the_same_bidirectional_flow() {
    let input = concat!(
        "{\"timestamp_ms\":1,\"src_ip\":\"2001:0db8:0:0:0:0:0:1\",\"src_port\":4000,\"dst_ip\":\"2001:db8::2\",\"dst_port\":443,\"protocol\":\" TCP \",\"bytes\":100}\n",
        "{\"timestamp_ms\":2,\"src_ip\":\"2001:db8::2\",\"src_port\":443,\"dst_ip\":\"2001:db8::1\",\"dst_port\":4000,\"protocol\":\"TCP\",\"bytes\":50}\n"
    );
    let result = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: 5, burst_bytes: 1_000 },
    ).unwrap();

    assert_eq!(result.sessions.len(), 1);
    assert_eq!(result.sessions[0].bytes, 150);
    assert_eq!(result.sessions[0].protocol, "TCP");
    assert_eq!(result.sessions[0].endpoint_a.ip, "2001:db8::1");
}


#[test]
fn hot_flow_updates_compact_stale_expiry_entries_without_losing_state() {
    let mut input = String::new();
    for timestamp in 1..=5_000u64 {
        input.push_str(&format!(
            "{{\"timestamp_ms\":{},\"src_ip\":\"10.0.0.1\",\"src_port\":4000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":1}}\n",
            timestamp
        ));
    }
    input.push_str(
        "{\"timestamp_ms\":20000,\"src_ip\":\"10.0.0.3\",\"src_port\":4001,\"dst_ip\":\"10.0.0.4\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":7}\n"
    );

    let result = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: 10_000, burst_bytes: 1_000_000 },
    ).unwrap();

    assert_eq!(result.total_events, 5_001);
    assert_eq!(result.sessions.len(), 2);
    assert_eq!(result.sessions[0].event_count, 5_000);
    assert_eq!(result.sessions[0].bytes, 5_000);
    assert_eq!(result.metrics.peak_active_flows, 1);
    assert_eq!(result.metrics.idle_expired_flows, 1);
    assert!(result.metrics.expiry_heap_compactions > 0);
    assert!(result.metrics.expiry_heap_peak_entries <= 1_029);
}

#[test]
fn counters_saturate_and_timestamp_deadlines_do_not_overflow() {
    let input = format!(
        concat!(
            r#"{{"timestamp_ms":0,"src_ip":"10.0.0.1","src_port":1000,"dst_ip":"10.0.0.2","dst_port":443,"protocol":"TCP","bytes":{},"packets":{}}}"#,
            "\n",
            r#"{{"timestamp_ms":{},"src_ip":"10.0.0.1","src_port":1000,"dst_ip":"10.0.0.2","dst_port":443,"protocol":"TCP","bytes":1,"packets":1}}"#
        ),
        u64::MAX,
        u64::MAX,
        i64::MAX
    );
    let result = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: i64::MAX, burst_bytes: u64::MAX },
    ).unwrap();

    assert_eq!(result.total_events, 2);
    assert_eq!(result.total_bytes, u64::MAX);
    assert_eq!(result.total_packets, u64::MAX);
    assert_eq!(result.sessions.len(), 1);
    assert_eq!(result.sessions[0].event_count, 2);
    assert_eq!(result.sessions[0].bytes, u64::MAX);
    assert_eq!(result.sessions[0].packets, u64::MAX);
    assert_eq!(result.sessions[0].duration_ms(), i64::MAX);
    assert_eq!(result.edges.len(), 1);
    assert_eq!(result.edges[0].bytes, u64::MAX);
}


#[test]
fn idle_timeout_boundary_is_inclusive_and_expiration_is_global() {
    let input = concat!(
        "{\"timestamp_ms\":100,\"src_ip\":\"10.0.0.1\",\"src_port\":4000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":10}\n",
        "{\"timestamp_ms\":110,\"src_ip\":\"10.0.0.1\",\"src_port\":4000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":20}\n",
        "{\"timestamp_ms\":121,\"src_ip\":\"10.0.0.1\",\"src_port\":4000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":30}"
    );
    let result = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig { idle_timeout_ms: 10, burst_bytes: 1_000 },
    ).unwrap();

    assert_eq!(result.sessions.len(), 2);
    assert_eq!(result.sessions[0].started_at_ms, 100);
    assert_eq!(result.sessions[0].ended_at_ms, 110);
    assert_eq!(result.sessions[0].bytes, 30);
    assert_eq!(result.sessions[1].started_at_ms, 121);
    assert_eq!(result.sessions[1].bytes, 30);
    assert_eq!(result.metrics.idle_expired_flows, 1);
}

#[test]
fn malformed_records_and_out_of_order_timestamps_are_rejected_with_line_context() {
    let invalid_records = [
        r#"{"timestamp_ms":-1,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"TCP","bytes":1}"#,
        r#"{"timestamp_ms":1,"src_ip":"not-an-ip","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"TCP","bytes":1}"#,
        r#"{"timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"  ","bytes":1}"#,
        r#"{"timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"TC\\u0001P","bytes":1}"#,
        r#"{"timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"TCP","bytes":1,"packets":0}"#,
    ];

    for record in invalid_records {
        let error = analyze_reader(Cursor::new(record), &AnalyzerConfig { idle_timeout_ms: 1_000, burst_bytes: 500 }).unwrap_err();
        assert!(error.to_string().contains("line 1"), "{error}");
    }

    let ordered = concat!(
        r#"{"timestamp_ms":2,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"TCP","bytes":1}"#,
        "\n",
        r#"{"timestamp_ms":1,"src_ip":"10.0.0.1","src_port":1,"dst_ip":"10.0.0.2","dst_port":2,"protocol":"TCP","bytes":1}"#
    );
    let error = analyze_reader(Cursor::new(ordered), &AnalyzerConfig { idle_timeout_ms: 1_000, burst_bytes: 500 }).unwrap_err();
    assert!(error.to_string().contains("line 2"));
}
