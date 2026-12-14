use std::collections::BTreeMap;
use std::io::Cursor;
use traceveil::{analyze_reader, AnalyzerConfig};

#[test]
fn deterministic_mixed_direction_corpus_matches_independent_session_totals() {
    const FLOWS: u64 = 12;
    const EVENTS: u64 = 50_000;
    const EPOCH_SIZE: u64 = 5_000;

    let mut input = String::with_capacity(8 * 1024 * 1024);
    let mut expected_bytes = BTreeMap::<(u64, u64), u64>::new();
    let mut expected_packets = BTreeMap::<(u64, u64), u64>::new();
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    let mut total_bytes = 0u64;
    let mut total_packets = 0u64;

    for index in 0..EVENTS {
        random ^= random << 7;
        random ^= random >> 9;
        random ^= random << 8;
        let flow = index % FLOWS;
        let epoch = index / EPOCH_SIZE;
        let bytes = random % 1_400 + 64;
        let packets = random % 5 + 1;
        let timestamp = index + 1 + epoch * 100;
        let source = format!("10.0.0.{}", flow + 1);
        let destination = format!("192.0.2.{}", flow + 1);
        let source_port = 20_000 + flow as u16;
        let destination_port = 443;
        let (src_ip, src_port, dst_ip, dst_port) = if random & 1 == 0 {
            (&source, source_port, &destination, destination_port)
        } else {
            (&destination, destination_port, &source, source_port)
        };

        input.push_str(&format!(
            "{{\"timestamp_ms\":{},\"src_ip\":\"{}\",\"src_port\":{},\"dst_ip\":\"{}\",\"dst_port\":{},\"protocol\":\"TCP\",\"bytes\":{},\"packets\":{}}}\n",
            timestamp, src_ip, src_port, dst_ip, dst_port, bytes, packets
        ));
        *expected_bytes.entry((epoch, flow)).or_default() += bytes;
        *expected_packets.entry((epoch, flow)).or_default() += packets;
        total_bytes += bytes;
        total_packets += packets;
    }

    let result = analyze_reader(
        Cursor::new(input),
        &AnalyzerConfig {
            idle_timeout_ms: 20,
            burst_bytes: u64::MAX,
        },
    )
    .unwrap();

    let mut actual_bytes: Vec<_> = result
        .sessions
        .iter()
        .map(|session| session.bytes)
        .collect();
    let mut expected_bytes: Vec<_> = expected_bytes.into_values().collect();
    let mut actual_packets: Vec<_> = result
        .sessions
        .iter()
        .map(|session| session.packets)
        .collect();
    let mut expected_packets: Vec<_> = expected_packets.into_values().collect();
    actual_bytes.sort_unstable();
    expected_bytes.sort_unstable();
    actual_packets.sort_unstable();
    expected_packets.sort_unstable();

    assert_eq!(result.total_events, EVENTS);
    assert_eq!(result.total_bytes, total_bytes);
    assert_eq!(result.total_packets, total_packets);
    assert_eq!(result.sessions.len(), 120);
    assert_eq!(actual_bytes, expected_bytes);
    assert_eq!(actual_packets, expected_packets);
    assert_eq!(
        result
            .sessions
            .iter()
            .map(|session| session.event_count)
            .sum::<u64>(),
        EVENTS
    );
    assert_eq!(
        result
            .sessions
            .iter()
            .map(|session| session.packets)
            .sum::<u64>(),
        total_packets
    );
    assert!(result.sessions.iter().all(|session| {
        session.a_to_b_bytes.saturating_add(session.b_to_a_bytes) == session.bytes
    }));
    assert_eq!(result.metrics.idle_expired_flows, 108);
}
