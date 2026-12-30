use std::io::Cursor;
use std::time::{Duration, Instant};
use traceveil::{analyze_reader, analyze_reader_streaming, AnalyzerConfig};

const SAMPLES: usize = 21;

fn percentiles(mut samples: Vec<Duration>) -> (Duration, Duration) {
    samples.sort_unstable();
    (samples[samples.len() / 2], samples[samples.len() - 1])
}

fn run(name: &str, input: &str) {
    let bytes = input.len();
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut events = 0;
    let mut sessions = 0;
    let mut peak_active = 0;
    let mut idle_expired = 0;
    for _ in 0..SAMPLES {
        let started = Instant::now();
        let result = analyze_reader(Cursor::new(input.as_bytes()), &AnalyzerConfig::default())
            .expect("benchmark input is valid");
        samples.push(started.elapsed());
        events = result.total_events;
        sessions = result.sessions.len();
        peak_active = result.metrics.peak_active_flows;
        idle_expired = result.metrics.idle_expired_flows;
    }
    let (p50, p99) = percentiles(samples);
    let mib_per_second = bytes as f64 / (1024.0 * 1024.0) / p50.as_secs_f64();
    let events_per_second = events as f64 / p50.as_secs_f64();
    println!(
        "workload={name} mode=full-history samples={SAMPLES} events={events} sessions={sessions} peak_active={peak_active} idle_expired={idle_expired} input_mib={} p50_ms={:.3} p99_ms={:.3} mib_s_p50={:.2} events_s_p50={:.0} events_s_at_p99={:.0}",
        bytes / (1024 * 1024), p50.as_secs_f64() * 1e3, p99.as_secs_f64() * 1e3,
        mib_per_second, events_per_second, events as f64 / p99.as_secs_f64(),
    );
}

fn run_streaming(name: &str, input: &str) {
    let bytes = input.len();
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut events = 0;
    let mut sessions = 0;
    let mut edges = 0;
    let mut peak_active = 0;
    let mut idle_expired = 0;
    let mut pagerank_iterations = 0;
    let mut parallel_execution = false;
    for _ in 0..SAMPLES {
        let started = Instant::now();
        let result =
            analyze_reader_streaming(Cursor::new(input.as_bytes()), &AnalyzerConfig::default())
                .expect("benchmark input is valid");
        samples.push(started.elapsed());
        events = result.total_events;
        sessions = result.sessions;
        edges = result.edges.len();
        peak_active = result.metrics.peak_active_flows;
        idle_expired = result.metrics.idle_expired_flows;
        pagerank_iterations = result.graph.pagerank_iterations;
        parallel_execution = result.graph.parallel_execution;
    }
    let (p50, p99) = percentiles(samples);
    let mib_per_second = bytes as f64 / (1024.0 * 1024.0) / p50.as_secs_f64();
    let events_per_second = events as f64 / p50.as_secs_f64();
    println!(
        "workload={name} mode=stream-summary samples={SAMPLES} events={events} sessions={sessions} edges={edges} peak_active={peak_active} idle_expired={idle_expired} pagerank_iterations={pagerank_iterations} parallel_graph={parallel_execution} input_mib={} p50_ms={:.3} p99_ms={:.3} mib_s_p50={:.2} events_s_p50={:.0} events_s_at_p99={:.0}",
        bytes / (1024 * 1024), p50.as_secs_f64() * 1e3, p99.as_secs_f64() * 1e3,
        mib_per_second, events_per_second, events as f64 / p99.as_secs_f64(),
    );
}

fn main() {
    let mut steady = String::with_capacity(18 * 1024 * 1024);
    for index in 0..200_000u64 {
        let source = 10 + (index % 200);
        let destination = 1 + (index % 20);
        steady.push_str(&format!(
            r#"{{"timestamp_ms":{},"src_ip":"10.1.0.{}","src_port":{},"dst_ip":"192.0.2.{}","dst_port":443,"protocol":"TCP","bytes":{},"packets":1}}"#,
            index + 1, source, 40000 + (index % 1000), destination, 700 + (index % 900)
        ));
        steady.push('\n');
    }
    run("steady-reuse", &steady);
    run_streaming("steady-reuse", &steady);

    let mut churn = String::with_capacity(20 * 1024 * 1024);
    for index in 0..100_000u64 {
        let host = 1 + (index % 250);
        let subnet = 1 + ((index / 250) % 250);
        churn.push_str(&format!(
            r#"{{"timestamp_ms":{},"src_ip":"10.{}.{}.{}","src_port":{},"dst_ip":"192.0.2.1","dst_port":443,"protocol":"UDP","bytes":{},"packets":1}}"#,
            index * 40 + 1, 1 + (index / 62_500), subnet, host, 30000 + (index % 30000), 64 + (index % 1400)
        ));
        churn.push('\n');
    }
    run("high-churn", &churn);
    run_streaming("high-churn", &churn);
}
