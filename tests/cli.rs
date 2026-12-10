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
    assert!(fs::read_to_string(graph).unwrap().contains("<edge"));
    assert!(fs::read_to_string(timeline).unwrap().contains("100,150,50,TCP"));
    let html = fs::read_to_string(html).unwrap();
    assert!(html.contains("<canvas id=\\"graph\\">"));
    assert!(html.contains("TRACEVEIL / FLOW GRAPH"));
}
