use std::io::Cursor;
use std::time::Instant;
use traceveil::{analyze_reader, AnalyzerConfig};

fn main() {
    let mut input = String::with_capacity(18 * 1024 * 1024);
    for index in 0..200_000u64 {
        let source = 10 + (index % 200);
        let destination = 1 + (index % 20);
        input.push_str(&format!(
            "{{\"timestamp_ms\":{},\"src_ip\":\"10.1.0.{}\",\"src_port\":{},\"dst_ip\":\"192.0.2.{}\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":{},\"packets\":1}}\n",
            index + 1, source, 40000 + (index % 1000), destination, 700 + (index % 900)
        ));
    }
    let bytes = input.len();
    let started = Instant::now();
    let result = analyze_reader(Cursor::new(input), &AnalyzerConfig::default()).expect("benchmark input is valid");
    let elapsed = started.elapsed();
    let mib_per_second = bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    println!("events={} sessions={} input_mib={} elapsed_ms={} throughput_mib_s={:.2}",
        result.total_events, result.sessions.len(), bytes / (1024 * 1024), elapsed.as_millis(), mib_per_second);
}
