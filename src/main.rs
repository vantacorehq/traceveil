use anyhow::Context;
use clap::{Parser, Subcommand};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::PathBuf;
use traceveil::{
    analyze_reader, analyze_reader_streaming, write_graphml, write_interactive_html,
    write_timeline_csv, AnalyzerConfig, Insights,
};

#[derive(Parser)]
#[command(
    name = "traceveil",
    version,
    about = "Streaming network-flow analysis and session reconstruction"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyze newline-delimited network flow events.
    Analyze {
        /// Input JSONL file. Use '-' to read from stdin.
        input: PathBuf,
        /// Write the complete analysis as JSON to this path.
        #[arg(long)]
        json_out: Option<PathBuf>,
        /// Write the host communication graph as GraphML.
        #[arg(long)]
        graphml_out: Option<PathBuf>,
        /// Write a chronological CSV session timeline.
        #[arg(long)]
        timeline_out: Option<PathBuf>,
        /// Write ranked host, protocol and conversation insights as JSON.
        #[arg(long)]
        insights_out: Option<PathBuf>,
        /// Write a bounded-memory summary instead of retaining complete session history.
        #[arg(long)]
        stream_summary: bool,
        /// Write a self-contained interactive HTML flow graph.
        #[arg(long)]
        html_out: Option<PathBuf>,
        /// Split a flow after this much inactivity.
        #[arg(long, default_value_t = 30_000)]
        idle_timeout_ms: i64,
        /// Flag sessions whose aggregate traffic reaches this byte count.
        #[arg(long, default_value_t = 1_000_000)]
        burst_bytes: u64,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Analyze {
            input,
            json_out,
            graphml_out,
            timeline_out,
            insights_out,
            stream_summary,
            html_out,
            idle_timeout_ms,
            burst_bytes,
        } => {
            let config = AnalyzerConfig {
                idle_timeout_ms,
                burst_bytes,
            };
            if stream_summary {
                anyhow::ensure!(
                    graphml_out.is_none()
                        && timeline_out.is_none()
                        && insights_out.is_none()
                        && html_out.is_none(),
                    "--stream-summary cannot be combined with session-history exports"
                );
                let summary = if input.as_os_str().to_string_lossy() == "-" {
                    analyze_reader_streaming(BufReader::new(std::io::stdin().lock()), &config)?
                } else {
                    let file = File::open(&input)
                        .with_context(|| format!("opening {}", input.display()))?;
                    analyze_reader_streaming(BufReader::new(file), &config)?
                };
                if let Some(path) = json_out {
                    let file = File::create(&path)
                        .with_context(|| format!("creating {}", path.display()))?;
                    let mut writer = BufWriter::new(file);
                    serde_json::to_writer_pretty(&mut writer, &summary)?;
                    writer.flush()?;
                } else {
                    let stdout = std::io::stdout();
                    let mut writer = stdout.lock();
                    serde_json::to_writer_pretty(&mut writer, &summary)?;
                    writeln!(writer)?;
                    writer.flush()?;
                }
                eprintln!(
                    "streamed {} events, {} sessions, {} bytes, {} anomalies ({} samples retained)",
                    summary.total_events,
                    summary.sessions,
                    summary.total_bytes,
                    summary.anomaly_count,
                    summary.anomaly_samples.len()
                );
                return Ok(());
            }
            let analysis = if input.as_os_str().to_string_lossy() == "-" {
                analyze_reader(BufReader::new(std::io::stdin().lock()), &config)?
            } else {
                let file =
                    File::open(&input).with_context(|| format!("opening {}", input.display()))?;
                analyze_reader(BufReader::new(file), &config)?
            };

            if let Some(path) = json_out {
                let file =
                    File::create(&path).with_context(|| format!("creating {}", path.display()))?;
                let mut writer = BufWriter::new(file);
                serde_json::to_writer_pretty(&mut writer, &analysis)?;
                writer.flush()?;
            } else {
                let stdout = std::io::stdout();
                let mut writer = stdout.lock();
                serde_json::to_writer_pretty(&mut writer, &analysis)?;
                writeln!(writer)?;
                writer.flush()?;
            }

            if let Some(path) = timeline_out {
                let file =
                    File::create(&path).with_context(|| format!("creating {}", path.display()))?;
                write_timeline_csv(&analysis, BufWriter::new(file))?;
            }

            if let Some(path) = insights_out {
                let file =
                    File::create(&path).with_context(|| format!("creating {}", path.display()))?;
                let mut writer = BufWriter::new(file);
                serde_json::to_writer_pretty(&mut writer, &Insights::from_analysis(&analysis))?;
                writer.flush()?;
            }

            if let Some(path) = html_out {
                let file =
                    File::create(&path).with_context(|| format!("creating {}", path.display()))?;
                write_interactive_html(&analysis, BufWriter::new(file))?;
            }

            if let Some(path) = graphml_out {
                let file =
                    File::create(&path).with_context(|| format!("creating {}", path.display()))?;
                write_graphml(&analysis, BufWriter::new(file))?;
            }

            eprintln!(
                "analyzed {} events, {} sessions, {} bytes, {} anomalies",
                analysis.total_events,
                analysis.sessions.len(),
                analysis.total_bytes,
                analysis.anomalies.len()
            );
        }
    }
    Ok(())
}
