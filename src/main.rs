use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use clap::{CommandFactory, Parser, Subcommand};

use pktwatch::attribution::default_attributor;
use pktwatch::capture::offline::OfflinePcapSource;
use pktwatch::capture::BackpressurePolicy;
#[cfg(feature = "live-capture")]
use pktwatch::capture::PacketSource;
use pktwatch::config::{Config, DisplayFilter};
use pktwatch::doctor::run_doctor;
#[cfg(feature = "live-capture")]
use pktwatch::run_full_source_pipeline;
#[cfg(not(feature = "live-capture"))]
use pktwatch::ui::picker::run_offline_picker_screen;
#[cfg(feature = "live-capture")]
use pktwatch::ui::picker::{run_interface_picker, PickerOutcome};
use pktwatch::{run_full_replay, run_tui_pipeline, FullAnalysisOptions};

#[derive(Debug, Parser)]
#[command(
    name = "pktwatch",
    version,
    about = "Deep Packet Analyzer, Alert Engine & PQC Auditor"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Replay an offline PCAP or PCAPNG file directly in the TUI
    #[arg(value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Skip the interface picker and capture immediately on the primary active interface
    #[arg(long, conflicts_with = "file")]
    pub auto: bool,

    /// Path to TOML rule/threshold configuration file
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Initial display filter expression (e.g., "proto==tls and sni~=example")
    #[arg(long, global = true, value_name = "EXPR")]
    pub filter: Option<String>,

    /// Allow non-blocking low-rate active path probes in Inspector tab [4] during live capture
    #[arg(long, global = true, default_value_t = false)]
    pub enable_active_probes: bool,

    /// Serve localhost web dashboard on 127.0.0.1
    #[arg(long, global = true, default_value_t = false)]
    pub web: bool,

    /// Port for the localhost web dashboard (bound strictly to 127.0.0.1)
    #[arg(long, global = true, default_value_t = 7878, value_name = "PORT")]
    pub web_port: u16,

    /// Optional MaxMindDB (.mmdb) database path(s) for offline GeoIP/ASN enrichment
    #[arg(long, global = true, value_name = "PATH")]
    pub mmdb: Vec<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Capture live traffic from one or more network interfaces
    Live {
        #[arg(short = 'i', long = "interface", required = true)]
        interfaces: Vec<String>,
        #[arg(long)]
        bpf: Option<String>,
        #[arg(long)]
        headless: bool,
        #[arg(long, default_value = "pktwatch.db")]
        db: PathBuf,
        #[arg(long)]
        jsonl: Option<PathBuf>,
        #[arg(long, default_value = "./evidence")]
        evidence_dir: PathBuf,
    },
    /// Replay an offline PCAP or PCAPNG capture file
    Replay {
        file: PathBuf,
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
    },
    /// Generate a Post-Quantum Cryptography (PQC) TLS audit report from a capture
    PqcReport {
        file: PathBuf,
        #[arg(long)]
        fail_on_classical: bool,
    },
    /// Check capture privileges, Npcap/libpcap readiness, Graphviz, and MMDB databases
    Doctor,
}

#[cfg(not(feature = "live-capture"))]
#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("`--auto` live capture requires the `live-capture` Cargo feature (rebuild without `--no-default-features`)")]
    LiveCaptureCompiledOut,
}

pub fn validate_cli(cli: &Cli) -> Result<(), String> {
    if cli.command.is_some() && (cli.file.is_some() || cli.auto) {
        return Err(
            "positional <FILE> and `--auto` cannot be combined with a subcommand".to_string(),
        );
    }
    Ok(())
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

fn merge_mmdb_paths(cfg: &Config, cli_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut merged = cfg.enrich.mmdb_paths.clone();
    merged.extend(cli_paths.iter().cloned());
    merged
}

fn build_live_options(
    cli: &Cli,
    cfg: Config,
    df: Option<DisplayFilter>,
    db: Option<PathBuf>,
    jsonl: Option<PathBuf>,
    evidence_dir: PathBuf,
) -> FullAnalysisOptions {
    let mmdb_paths = merge_mmdb_paths(&cfg, &cli.mmdb);
    FullAnalysisOptions {
        config: cfg,
        is_live: true,
        enable_evidence_slicer: true,
        evidence_dir,
        sqlite_path: db,
        jsonl_path: jsonl,
        json_report_path: None,
        display_filter: df,
        display_filter_expr: cli.filter.clone(),
        source_label: None,
        attributor: Some(default_attributor(true)),
        backpressure_policy: BackpressurePolicy::DropAndCount,
        enable_active_probes: cli.enable_active_probes,
        web_enabled: cli.web,
        web_port: cli.web_port,
        mmdb_paths,
    }
}

fn run_live_interfaces(
    interfaces: &[String],
    bpf: Option<&str>,
    headless: bool,
    options: FullAnalysisOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "live-capture")]
    {
        let mut options = options;
        let stop = Arc::new(AtomicBool::new(false));
        let (source, label): (Box<dyn PacketSource>, String) =
            pktwatch::capture::live::open_live_capture_sources(interfaces, bpf, Arc::clone(&stop))?;
        options.source_label = Some(label);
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
        let _ = (interfaces, bpf, headless, options);
        Err(Box::new(CliError::LiveCaptureCompiledOut))
    }
}

fn run_replay_tui_or_headless(
    cli: &Cli,
    file: PathBuf,
    headless: bool,
    json_out: Option<PathBuf>,
    db: Option<PathBuf>,
    jsonl: Option<PathBuf>,
    evidence_dir: PathBuf,
) -> ExitCode {
    let cfg = match load_config(cli.config.as_ref()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Config error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let df = match parse_filter(cli.filter.as_deref()) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Filter error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mmdb_paths = merge_mmdb_paths(&cfg, &cli.mmdb);
    let opts = FullAnalysisOptions {
        config: cfg,
        is_live: false,
        enable_evidence_slicer: true,
        evidence_dir,
        sqlite_path: db,
        jsonl_path: jsonl,
        json_report_path: json_out,
        display_filter: df,
        display_filter_expr: cli.filter.clone(),
        source_label: Some(file.display().to_string()),
        attributor: Some(default_attributor(false)),
        backpressure_policy: BackpressurePolicy::Block,
        enable_active_probes: false,
        web_enabled: cli.web,
        web_port: cli.web_port,
        mmdb_paths,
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(msg) = validate_cli(&cli) {
        eprintln!("Argument error: {msg}");
        return ExitCode::FAILURE;
    }

    match &cli.command {
        Some(Commands::Live {
            interfaces,
            bpf,
            headless,
            db,
            jsonl,
            evidence_dir,
        }) => {
            let cfg = match load_config(cli.config.as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let df = match parse_filter(cli.filter.as_deref()) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Filter error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let opts = build_live_options(
                &cli,
                cfg,
                df,
                Some(db.clone()),
                jsonl.clone(),
                evidence_dir.clone(),
            );
            if let Err(err) = run_live_interfaces(interfaces, bpf.as_deref(), *headless, opts) {
                eprintln!("Live capture error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Some(Commands::Replay {
            file,
            headless,
            json_out,
            db,
            jsonl,
            evidence_dir,
        }) => run_replay_tui_or_headless(
            &cli,
            file.clone(),
            *headless,
            json_out.clone(),
            db.clone(),
            jsonl.clone(),
            evidence_dir.clone(),
        ),
        Some(Commands::PqcReport {
            file,
            fail_on_classical,
        }) => {
            let cfg = match load_config(cli.config.as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mmdb_paths = merge_mmdb_paths(&cfg, &cli.mmdb);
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
                enable_active_probes: false,
                web_enabled: false,
                web_port: cli.web_port,
                mmdb_paths,
            };
            match run_full_replay(file, opts) {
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
                    println!(
                        "{:<28} {:<22} {:<20} {:<22} {:<5} JA4",
                        "SNI", "Server", "Status", "Group", "HRR"
                    );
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
                    if *fail_on_classical && s.has_non_pqc_risk() {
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
        Some(Commands::Doctor) => {
            let cfg = match load_config(cli.config.as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let mmdb_paths = merge_mmdb_paths(&cfg, &cli.mmdb);
            let report = run_doctor(&mmdb_paths);
            println!("{}", report.format_text());
            if report.has_failures() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        None => {
            if let Some(file) = cli.file.clone() {
                return run_replay_tui_or_headless(
                    &cli,
                    file,
                    false,
                    None,
                    None,
                    None,
                    PathBuf::from("./evidence"),
                );
            }

            if cli.auto {
                let cfg = match load_config(cli.config.as_ref()) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Config error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let df = match parse_filter(cli.filter.as_deref()) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("Filter error: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let opts = build_live_options(
                    &cli,
                    cfg,
                    df,
                    Some(PathBuf::from("pktwatch.db")),
                    None,
                    PathBuf::from("./evidence"),
                );

                #[cfg(feature = "live-capture")]
                {
                    let iface = match pktwatch::capture::live::ensure_npcap_ready()
                        .and_then(|()| pktwatch::capture::live::select_default_interface())
                    {
                        Ok(name) => name,
                        Err(err) => {
                            eprintln!("Auto-capture error: {err}");
                            return ExitCode::FAILURE;
                        }
                    };
                    if let Err(err) = run_live_interfaces(&[iface], None, false, opts) {
                        eprintln!("Live capture error: {err}");
                        return ExitCode::FAILURE;
                    }
                    return ExitCode::SUCCESS;
                }
                #[cfg(not(feature = "live-capture"))]
                {
                    let _ = opts;
                    eprintln!("Auto-capture error: {}", CliError::LiveCaptureCompiledOut);
                    return ExitCode::FAILURE;
                }
            }

            // Bare `pktwatch`: interactive interface picker (or offline picker/help screen)
            #[cfg(feature = "live-capture")]
            {
                let _ = pktwatch::capture::live::ensure_npcap_ready();
                match run_interface_picker() {
                    Ok(PickerOutcome::Selected(ifaces)) => {
                        let cfg = match load_config(cli.config.as_ref()) {
                            Ok(c) => c,
                            Err(e) => {
                                eprintln!("Config error: {e}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let df = match parse_filter(cli.filter.as_deref()) {
                            Ok(f) => f,
                            Err(e) => {
                                eprintln!("Filter error: {e}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let opts = build_live_options(
                            &cli,
                            cfg,
                            df,
                            Some(PathBuf::from("pktwatch.db")),
                            None,
                            PathBuf::from("./evidence"),
                        );
                        if let Err(err) = run_live_interfaces(&ifaces, None, false, opts) {
                            eprintln!("Live capture error: {err}");
                            return ExitCode::FAILURE;
                        }
                        ExitCode::SUCCESS
                    }
                    Ok(PickerOutcome::Quit) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("Interface picker error: {err}");
                        ExitCode::FAILURE
                    }
                }
            }
            #[cfg(not(feature = "live-capture"))]
            {
                if let Err(err) = run_offline_picker_screen() {
                    eprintln!("Offline picker error: {err}");
                    return ExitCode::FAILURE;
                }
                ExitCode::SUCCESS
            }
        }
    }
}

pub fn debug_assert_cli() {
    Cli::command().debug_assert();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_debug_assert_succeeds() {
        debug_assert_cli();
    }

    #[test]
    fn cli_parses_all_shorthand_global_and_multi_iface_forms() {
        // 1. Bare `pktwatch`
        let bare = Cli::try_parse_from(["pktwatch"]).expect("bare");
        assert!(bare.command.is_none());
        assert!(bare.file.is_none());
        assert!(!bare.auto);
        assert_eq!(bare.web_port, 7878);
        assert!(!bare.web);
        assert!(!bare.enable_active_probes);
        assert!(validate_cli(&bare).is_ok());

        // 2. Positional `.pcap`
        let pos = Cli::try_parse_from(["pktwatch", "dump.pcap"]).expect("positional");
        assert_eq!(pos.file, Some(PathBuf::from("dump.pcap")));
        assert!(pos.command.is_none());
        assert!(validate_cli(&pos).is_ok());

        // 3. `--auto`
        let auto = Cli::try_parse_from(["pktwatch", "--auto"]).expect("auto");
        assert!(auto.auto);
        assert!(auto.file.is_none());
        assert!(validate_cli(&auto).is_ok());

        // 4. `--web dump.pcap` (must NOT consume dump.pcap as a port!)
        let web_pos = Cli::try_parse_from(["pktwatch", "--web", "dump.pcap"]).expect("web pos");
        assert!(web_pos.web);
        assert_eq!(web_pos.web_port, 7878);
        assert_eq!(web_pos.file, Some(PathBuf::from("dump.pcap")));
        assert!(validate_cli(&web_pos).is_ok());

        // 5. `--web live -i wlan0`
        let web_before =
            Cli::try_parse_from(["pktwatch", "--web", "live", "-i", "wlan0"]).expect("web live");
        assert!(web_before.web);
        assert!(matches!(web_before.command, Some(Commands::Live { .. })));
        assert!(validate_cli(&web_before).is_ok());

        // 6. `live -i wlan0 --web`
        let web_after =
            Cli::try_parse_from(["pktwatch", "live", "-i", "wlan0", "--web"]).expect("live web");
        assert!(web_after.web);
        assert!(matches!(web_after.command, Some(Commands::Live { .. })));

        // 7. `replay dump.pcap --mmdb foo.mmdb`
        let mmdb_replay = Cli::try_parse_from([
            "pktwatch",
            "replay",
            "dump.pcap",
            "--mmdb",
            "foo.mmdb",
            "--mmdb",
            "bar.mmdb",
        ])
        .expect("replay mmdb");
        assert_eq!(
            mmdb_replay.mmdb,
            vec![PathBuf::from("foo.mmdb"), PathBuf::from("bar.mmdb")]
        );
        assert!(matches!(mmdb_replay.command, Some(Commands::Replay { .. })));

        // 8. Global `--filter`, `--config`, `--web-port`, `--enable-active-probes`
        let global_flags = Cli::try_parse_from([
            "pktwatch",
            "--filter",
            "proto==tls",
            "--config",
            "rules.toml",
            "--web-port",
            "9090",
            "--enable-active-probes",
            "live",
            "-i",
            "wlan0",
            "-i",
            "tailscale0",
        ])
        .expect("global flags + multi -i");
        assert_eq!(global_flags.filter.as_deref(), Some("proto==tls"));
        assert_eq!(global_flags.config, Some(PathBuf::from("rules.toml")));
        assert_eq!(global_flags.web_port, 9090);
        assert!(global_flags.enable_active_probes);
        match &global_flags.command {
            Some(Commands::Live { interfaces, .. }) => {
                assert_eq!(
                    interfaces,
                    &vec!["wlan0".to_string(), "tailscale0".to_string()]
                );
            }
            other => panic!("expected Live, got {other:?}"),
        }

        // 9. `doctor`
        let doc =
            Cli::try_parse_from(["pktwatch", "doctor", "--mmdb", "city.mmdb"]).expect("doctor");
        assert!(matches!(doc.command, Some(Commands::Doctor)));
        assert_eq!(doc.mmdb, vec![PathBuf::from("city.mmdb")]);

        // 10. Conflicts
        assert!(
            Cli::try_parse_from(["pktwatch", "--auto", "dump.pcap"]).is_err(),
            "--auto must conflict with positional file"
        );
        let file_plus_sub = Cli::try_parse_from(["pktwatch", "dump.pcap", "live", "-i", "eth0"]);
        if let Ok(parsed) = file_plus_sub {
            assert!(
                validate_cli(&parsed).is_err(),
                "positional file + subcommand must fail validation"
            );
        }
        let auto_plus_sub = Cli::try_parse_from(["pktwatch", "--auto", "live", "-i", "eth0"]);
        if let Ok(parsed) = auto_plus_sub {
            assert!(
                validate_cli(&parsed).is_err(),
                "--auto + subcommand must fail validation"
            );
        }
    }
}
