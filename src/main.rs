use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use pktwatch::attribution::default_attributor;
use pktwatch::capture::offline::OfflinePcapSource;
#[cfg(feature = "live-capture")]
use pktwatch::capture::PacketSource;
use pktwatch::capture::BackpressurePolicy;
use pktwatch::config::{Config, DisplayFilter};
#[cfg(feature = "live-capture")]
use pktwatch::run_full_source_pipeline;
use pktwatch::{run_full_replay, run_tui_pipeline, FullAnalysisOptions};

#[derive(Debug, Parser)]
#[command(name = "pktwatch", about = "Deep Packet Analyzer, Alert Engine & PQC Auditor")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Capture live traffic from a network interface
    Live {
        #[arg(short = 'i', long = "interface")]
        interface: String,
        #[arg(long)]
        bpf: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        headless: bool,
        #[arg(long, default_value = "pktwatch.db")]
        db: PathBuf,
        #[arg(long)]
        jsonl: Option<PathBuf>,
        #[arg(long, default_value = "./evidence")]
        evidence_dir: PathBuf,
        #[arg(long)]
        filter: Option<String>,
    },
    /// Replay an offline PCAP or PCAPNG capture file
    Replay {
        file: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        json_out: Option<PathBuf>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        jsonl: Option<PathBuf>,
        #[arg(long, default_value = "./evidence")]
        evidence_dir: PathBuf,
        #[arg(long)]
        filter: Option<String>,
    },
    /// Generate a Post-Quantum Cryptography (PQC) TLS audit report from a capture
    PqcReport {
        file: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        fail_on_classical: bool,
    },
}

fn load_config(path: Option<&PathBuf>) -> Result<Config, Box<dyn std::error::Error>> {
    match path {
        Some(p) => Ok(Config::from_path(p)?),
        None => Ok(Config::default()),
    }
}

fn parse_filter(expr: Option<&str>) -> Result<Option<DisplayFilter>, Box<dyn std::error::Error>> {
    match expr {
        Some(s) => Ok(Some(DisplayFilter::parse(s).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
        })?)),
        None => Ok(None),
    }
}

fn run_live(
    interface: &str,
    bpf: Option<&str>,
    headless: bool,
    options: FullAnalysisOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "live-capture")]
    {
        let stop = Arc::new(AtomicBool::new(false));
        let source: Box<dyn PacketSource> = Box::new(pktwatch::capture::live::LivePcapSource::open(
            interface,
            bpf,
            Arc::clone(&stop),
        )?);
        let report = if headless {
            run_full_source_pipeline(source, options, stop)?
        } else {
            run_tui_pipeline(source, options, stop)?
        };
        println!(
            "Captured: {}, Decoded: {}, Dropped: {}, Alerts: {}",
            report.captured_packets,
            report.decoded_packets,
            report.dropped_packets,
            report.alerts.len()
        );
        for alert in &report.alerts {
            println!("  {} (hits={})", alert.summary_line, alert.hit_count);
        }
        Ok(())
    }
    #[cfg(not(feature = "live-capture"))]
    {
        let _ = (interface, bpf, headless, options);
        Err("live capture requires the `live-capture` Cargo feature".into())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Live {
            interface,
            bpf,
            config,
            headless,
            db,
            jsonl,
            evidence_dir,
            filter,
        } => {
            let cfg = match load_config(config.as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let df = match parse_filter(filter.as_deref()) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Filter error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let opts = FullAnalysisOptions {
                config: cfg,
                is_live: true,
                enable_evidence_slicer: true,
                evidence_dir,
                sqlite_path: Some(db),
                jsonl_path: jsonl,
                json_report_path: None,
                display_filter: df,
                display_filter_expr: filter,
                source_label: Some(interface.clone()),
                attributor: Some(default_attributor(true)),
                backpressure_policy: BackpressurePolicy::DropAndCount,
            };
            if let Err(err) = run_live(&interface, bpf.as_deref(), headless, opts) {
                eprintln!("Live capture error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Commands::Replay {
            file,
            config,
            headless,
            json_out,
            db,
            jsonl,
            evidence_dir,
            filter,
        } => {
            let cfg = match load_config(config.as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let df = match parse_filter(filter.as_deref()) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Filter error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let opts = FullAnalysisOptions {
                config: cfg,
                is_live: false,
                enable_evidence_slicer: true,
                evidence_dir,
                sqlite_path: db,
                jsonl_path: jsonl,
                json_report_path: json_out,
                display_filter: df,
                display_filter_expr: filter,
                source_label: Some(file.display().to_string()),
                attributor: Some(default_attributor(false)),
                backpressure_policy: BackpressurePolicy::Block,
            };
            let res = if headless {
                run_full_replay(&file, opts)
            } else {
                match OfflinePcapSource::from_path(&file) {
                    Ok(source) => {
                        let stop = Arc::new(AtomicBool::new(false));
                        run_tui_pipeline(Box::new(source), opts, stop)
                    }
                    Err(e) => Err(e.into()),
                }
            };
            match res {
                Ok(report) => {
                    println!(
                        "Replayed {}: captured={}, decoded={}, matched={}, dropped={}, alerts={}, evidence={}",
                        file.display(),
                        report.captured_packets,
                        report.decoded_packets,
                        report.filtered_packets,
                        report.dropped_packets,
                        report.alerts.len(),
                        report.evidence_files.len()
                    );
                    for alert in &report.alerts {
                        println!("  {} (hits={})", alert.summary_line, alert.hit_count);
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Replay error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::PqcReport {
            file,
            config,
            fail_on_classical,
        } => {
            let cfg = match load_config(config.as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let opts = FullAnalysisOptions {
                config: cfg,
                is_live: false,
                enable_evidence_slicer: false,
                evidence_dir: PathBuf::from("./evidence"),
                sqlite_path: None,
                jsonl_path: None,
                json_report_path: None,
                display_filter: None,
                display_filter_expr: None,
                source_label: Some(file.display().to_string()),
                attributor: Some(default_attributor(false)),
                backpressure_policy: BackpressurePolicy::Block,
            };
            match run_full_replay(&file, opts) {
                Ok(report) => {
                    let s = &report.pqc_summary;
                    println!("=== PQC TLS Posture Report ({}) ===", file.display());
                    println!(
                        "Sessions: {} | PQC_PROTECTED: {} | PQC_DOWNGRADE: {} | CLASSICAL_ONLY: {} | OBSOLETE_DRAFT_PQC: {} | PENDING: {} | HRR: {}",
                        s.total_sessions,
                        s.pqc_protected,
                        s.pqc_downgrade,
                        s.classical_only,
                        s.obsolete_draft_pqc,
                        s.pending,
                        s.hrr_count
                    );
                    println!("{:<28} {:<22} {:<20} {:<22} {:<5} JA4", "SNI", "Server", "Status", "Group", "HRR");
                    for sess in &report.tls_sessions {
                        println!(
                            "{:<28} {:<22} {:<20} {:<22} {:<5} {}",
                            sess.sni.as_deref().unwrap_or("-"),
                            format!("{}:{}", sess.dst_ip, sess.dst_port),
                            sess.status.to_string(),
                            sess.negotiated_group.as_deref().unwrap_or("-"),
                            if sess.hrr_seen { "yes" } else { "no" },
                            sess.ja4.as_deref().unwrap_or("-"),
                        );
                    }
                    if fail_on_classical && s.has_non_pqc_risk() {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(err) => {
                    eprintln!("PQC report error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
