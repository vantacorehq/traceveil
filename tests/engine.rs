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
