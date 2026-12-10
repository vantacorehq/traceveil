use std::io::Cursor;
use std::time::Instant;
use traceveil::{analyze_reader, analyze_reader_streaming, AnalyzerConfig};

fn run(name: &str, input: String) {
    let bytes = input.len();
    let started = Instant::now();
    let result = analyze_reader(Cursor::new(input), &AnalyzerConfig::default())
        .expect("benchmark input is valid");
    let elapsed = started.elapsed();
    let mib_per_second = bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    let events_per_second = result.total_events as f64 / elapsed.as_secs_f64();
    println!(
        "workload={name} events={} sessions={} peak_active={} idle_expired={} input_mib={} elapsed_ms={} mib_s={:.2} events_s={:.0}",
        result.total_events,
        result.sessions.len(),
        result.metrics.peak_active_flows,
        result.metrics.idle_expired_flows,
        bytes / (1024 * 1024),
        elapsed.as_millis(),
        mib_per_second,
        events_per_second,
    );
}


fn run_streaming(name: &str, input: String) {
    let bytes = input.len();
    let started = Instant::now();
    let result = analyze_reader_streaming(Cursor::new(input), &AnalyzerConfig::default())
        .expect("benchmark input is valid");
    let elapsed = started.elapsed();
    let mib_per_second = bytes as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    let events_per_second = result.total_events as f64 / elapsed.as_secs_f64();
    println!(
        "workload={name} mode=stream-summary events={} sessions={} edges={} peak_active={} idle_expired={} anomaly_samples={} pagerank_iterations={} pagerank_converged={} input_mib={} elapsed_ms={} mib_s={:.2} events_s={:.0}",
        result.total_events,
        result.sessions,
        result.edges.len(),
        result.metrics.peak_active_flows,
        result.metrics.idle_expired_flows,
        result.anomaly_samples.len(),
        result.graph.pagerank_iterations,
        result.graph.pagerank_converged,
        bytes / (1024 * 1024),
        elapsed.as_millis(),
        mib_per_second,
        events_per_second,
    );
}

fn main() {
    let mut steady = String::with_capacity(18 * 1024 * 1024);
    for index in 0..200_000u64 {
        let source = 10 + (index % 200);
        let destination = 1 + (index % 20);
        steady.push_str(&format!(
            "{{\"timestamp_ms\":{},\"src_ip\":\"10.1.0.{}\",\"src_port\":{},\"dst_ip\":\"192.0.2.{}\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":{},\"packets\":1}}\n",
            index + 1, source, 40000 + (index % 1000), destination, 700 + (index % 900)
        ));
    }
    run("steady-reuse", steady.clone());
    run_streaming("steady-reuse", steady);

    let mut churn = String::with_capacity(20 * 1024 * 1024);
    for index in 0..100_000u64 {
        let host = 1 + (index % 250);
        let subnet = 1 + ((index / 250) % 250);
        churn.push_str(&format!(
            "{{\"timestamp_ms\":{},\"src_ip\":\"10.{}.{}.{}\",\"src_port\":{},\"dst_ip\":\"192.0.2.1\",\"dst_port\":443,\"protocol\":\"UDP\",\"bytes\":{},\"packets\":1}}\n",
            index * 40 + 1, 1 + (index / 62_500), subnet, host, 30000 + (index % 30000), 64 + (index % 1400)
        ));
    }
    run("high-churn", churn.clone());
    run_streaming("high-churn", churn);
}
