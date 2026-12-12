use std::fs;
use std::process::Command;

#[test]
fn cli_produces_json_graph_and_timeline_from_capture() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("capture.jsonl");
    let json = directory.path().join("analysis.json");
    let graph = directory.path().join("flows.graphml");
    let timeline = directory.path().join("timeline.csv");
    let html = directory.path().join("flows.html");
    let insights = directory.path().join("insights.json");
    fs::write(
        &input,
        concat!(
            "{\"timestamp_ms\":100,\"src_ip\":\"10.0.0.1\",\"src_port\":4000,\"dst_ip\":\"10.0.0.2\",\"dst_port\":443,\"protocol\":\"TCP\",\"bytes\":120}\n",
            "{\"timestamp_ms\":150,\"src_ip\":\"10.0.0.2\",\"src_port\":443,\"dst_ip\":\"10.0.0.1\",\"dst_port\":4000,\"protocol\":\"TCP\",\"bytes\":80}\n"
        ),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_traceveil"))
        .arg("analyze")
        .arg(&input)
        .arg("--json-out")
        .arg(&json)
        .arg("--graphml-out")
        .arg(&graph)
        .arg("--timeline-out")
        .arg(&timeline)
        .arg("--html-out")
        .arg(&html)
        .arg("--insights-out")
        .arg(&insights)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&fs::read(json).unwrap()).unwrap();
    assert_eq!(report["total_events"], 2);
    assert_eq!(report["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(report["edges"].as_array().unwrap().len(), 2);
    assert_eq!(report["metrics"]["peak_active_flows"], 1);
    assert!(fs::read_to_string(graph).unwrap().contains("<edge"));
    assert!(fs::read_to_string(timeline).unwrap().contains("100,150,50,TCP"));
    let html = fs::read_to_string(html).unwrap();
    assert!(html.contains(r#"<canvas id="graph">"#));
    assert!(html.contains("TRACEVEIL / FLOW GRAPH"));
    let insights: serde_json::Value = serde_json::from_slice(&fs::read(insights).unwrap()).unwrap();
    assert_eq!(insights["unique_hosts"], 2);
    assert_eq!(insights["unique_conversations"], 1);
    assert_eq!(insights["protocols"][0]["protocol"], "TCP");
}


#[test]
fn cli_exports_outbound_fanout_bursts() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("fanout.jsonl");
    let insights_path = directory.path().join("insights.json");
    let mut capture = String::new();

    for index in 1..=10 {
        let event = serde_json::json!({
            "timestamp_ms": index * 1_000,
            "src_ip": "10.0.0.1",
            "src_port": 20_000 + index,
            "dst_ip": format!("192.0.2.{index}"),
            "dst_port": 443,
            "protocol": "TCP",
            "bytes": 128
        });
        capture.push_str(&format!("{event}\n"));
    }
    fs::write(&input, capture).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_traceveil"))
        .arg("analyze")
        .arg(&input)
        .arg("--idle-timeout-ms")
        .arg("0")
        .arg("--insights-out")
        .arg(&insights_path)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let insights: serde_json::Value =
        serde_json::from_slice(&fs::read(insights_path).unwrap()).unwrap();
    assert_eq!(insights["fanout_bursts"].as_array().unwrap().len(), 1);
    assert_eq!(insights["fanout_bursts"][0]["host"], "10.0.0.1");
    assert_eq!(insights["fanout_bursts"][0]["unique_peers"], 10);
    assert_eq!(insights["fanout_bursts"][0]["sessions"], 10);
    assert_eq!(insights["fanout_bursts"][0]["bytes_out"], 1_280);
}


#[test]
fn cli_stream_summary_emits_bounded_history_report() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("capture.jsonl");
    let output_path = directory.path().join("summary.json");
    let mut capture = String::new();
    for index in 0..250u64 {
        let event = serde_json::json!({
            "timestamp_ms": index * 2,
            "src_ip": format!("10.0.{}.{}", index / 250, index % 250 + 1),
            "src_port": 20_000 + index as u16,
            "dst_ip": "192.0.2.1",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes": 2_000
        });
        capture.push_str(&format!("{event}\n"));
    }
    fs::write(&input, capture).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_traceveil"))
        .arg("analyze").arg(&input).arg("--stream-summary").arg("--burst-bytes").arg("1000")
        .arg("--json-out").arg(&output_path).output().unwrap();
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let summary: serde_json::Value = serde_json::from_slice(&fs::read(output_path).unwrap()).unwrap();
    assert_eq!(summary["total_events"], 250);
    assert_eq!(summary["sessions"], 250);
    assert_eq!(summary["anomaly_count"], 250);
    assert_eq!(summary["anomaly_samples"].as_array().unwrap().len(), 100);
    assert_eq!(summary["graph"]["node_count"], 251);
    assert!(summary.get("sessions_history").is_none());
}

#[test]
fn cli_rejects_stream_summary_with_session_exports() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("capture.jsonl");
    fs::write(&input, "").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_traceveil"))
        .arg("analyze").arg(&input).arg("--stream-summary").arg("--timeline-out")
        .arg(directory.path().join("timeline.csv")).output().unwrap();
    assert!(!result.status.success());
}


#[test]
fn html_export_escapes_script_terminators_and_javascript_line_separators() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("hostile-protocol.jsonl");
    let html_path = directory.path().join("graph.html");
    let event = serde_json::json!({
        "timestamp_ms": 1,
        "src_ip": "192.0.2.1",
        "src_port": 12345,
        "dst_ip": "198.51.100.2",
        "dst_port": 443,
        "protocol": "</script>\u{2028}\u{2029}<script>alert(1)</script>",
        "bytes": 1
    });
    fs::write(&input, format!("{event}\\n")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_traceveil"))
        .arg("analyze")
        .arg(&input)
        .arg("--html-out")
        .arg(&html_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let html = fs::read_to_string(html_path).unwrap();
    assert!(!html.contains("</script><script>"));
    assert!(!html.contains('\u{2028}'));
    assert!(!html.contains('\u{2029}'));
    assert!(html.contains("\\u003c/script\\u003e"));
    assert!(html.contains("\\u2028"));
    assert!(html.contains("\\u2029"));
}
