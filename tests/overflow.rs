use std::io::Cursor;
use traceveil::{analyze_reader, analyze_reader_streaming, AnalyzerConfig};

fn event(timestamp: u64, bytes: u64, packets: u64, source: &str) -> String {
    format!(
        r#"{{"timestamp_ms":{timestamp},"src_ip":"{source}","src_port":4000,"dst_ip":"192.0.2.1","dst_port":443,"protocol":"TCP","bytes":{bytes},"packets":{packets}}}"#
    )
}

fn config() -> AnalyzerConfig {
    AnalyzerConfig {
        idle_timeout_ms: 30_000,
        burst_bytes: u64::MAX,
    }
}

#[test]
fn full_analysis_rejects_capture_byte_total_overflow() {
    let input = format!(
        "{}\n{}",
        event(1, u64::MAX, 1, "10.0.0.1"),
        event(2, 1, 1, "10.0.0.2")
    );
    let error = analyze_reader(Cursor::new(input), &config()).unwrap_err();
    assert!(error.to_string().contains("capture byte counter overflow"));
}

#[test]
fn streaming_analysis_rejects_capture_byte_total_overflow() {
    let input = format!(
        "{}\n{}",
        event(1, u64::MAX, 1, "10.0.0.1"),
        event(2, 1, 1, "10.0.0.2")
    );
    let error = analyze_reader_streaming(Cursor::new(input), &config()).unwrap_err();
    assert!(error.to_string().contains("capture byte counter overflow"));
}

#[test]
fn full_analysis_rejects_capture_packet_total_overflow() {
    let input = format!(
        "{}\n{}",
        event(1, 1, u64::MAX, "10.0.0.1"),
        event(2, 1, 1, "10.0.0.2")
    );
    let error = analyze_reader(Cursor::new(input), &config()).unwrap_err();
    assert!(error
        .to_string()
        .contains("capture packet counter overflow"));
}

#[test]
fn streaming_analysis_rejects_capture_packet_total_overflow() {
    let input = format!(
        "{}\n{}",
        event(1, 1, u64::MAX, "10.0.0.1"),
        event(2, 1, 1, "10.0.0.2")
    );
    let error = analyze_reader_streaming(Cursor::new(input), &config()).unwrap_err();
    assert!(error.to_string().contains("capture packet counter overflow"));
}
