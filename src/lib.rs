pub mod attribution;
pub mod capture;
pub mod config;
pub mod decode;
pub mod detect;
pub mod doctor;
pub mod incident;
pub mod storage;
pub mod ui;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, Sender};
use serde::{Deserialize, Serialize};

use attribution::{default_attributor, ProcessAttributor};
use capture::{
    offline::OfflinePcapSource,
    ring_buffer::{RingBuffer, DEFAULT_RING_MAX_AGE_NS, DEFAULT_RING_MAX_BYTES},
    spawn_capture_thread, BackpressurePolicy, CaptureError, CaptureStats, CaptureStatsSnapshot,
    PacketSource, RawPacket, PACKET_CHANNEL_CAPACITY,
};
use config::{Config, DisplayFilter, Severity};
use decode::analyzer::{PacketAnalysis, ProtocolAnalyzer};
use decode::pqc::{named_group_name, PqcAuditStatus, PqcAuditor, TlsFlowAudit};
use decode::tcp_reassembly::{ReassemblerConfig, ReassemblyStats};
use decode::{dissect_packet, DecodeError, DecodedPacket, NetworkInfo};
use detect::{AlertEngine, AlertEvent};
use incident::slicer::{CompletedSlice, EvidenceSlicer};
use incident::storyboard::IncidentStoryboard;
use incident::CorrelationHub;
use storage::{AlertRecord, SinkCommand, StorageDispatcher, StorageWriterConfig};
use ui::web::WebServerHandle;
use ui::{
    build_packet_row, BeaconSnapshotRow, PacketRowSnapshot, UiSnapshot, UiTlsSession,
    MAX_UI_ALERTS, MAX_UI_BEACONS, MAX_UI_FLOWS, MAX_UI_PACKETS, MAX_UI_TLS_SESSIONS,
    PPS_HISTORY_LEN,
};

#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    #[error("capture error: {0}")]
    Capture(#[from] CaptureError),
    #[error("decode error: {0}")]
    Decode(#[from] DecodeError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("capture thread panicked")]
    CaptureThreadPanicked,
    #[error("analyzer thread panicked")]
    AnalyzerThreadPanicked,
}

#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub ring_max_age_ns: i64,
    pub ring_max_bytes: usize,
    pub backpressure_policy: BackpressurePolicy,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            ring_max_age_ns: DEFAULT_RING_MAX_AGE_NS,
            ring_max_bytes: DEFAULT_RING_MAX_BYTES,
            backpressure_policy: BackpressurePolicy::Block,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PipelineReport {
    pub stats: CaptureStatsSnapshot,
    pub decoded_packets: u64,
    pub decode_errors: u64,
    pub ring_buffered_packets: usize,
    pub ring_buffered_bytes: usize,
}

pub fn run_source_pipeline(
    source: Box<dyn PacketSource>,
    config: PipelineConfig,
    stop: Arc<AtomicBool>,
    mut on_packet: impl FnMut(&RawPacket, &DecodedPacket),
) -> Result<PipelineReport, PipelineError> {
    let (tx, rx) = bounded::<RawPacket>(PACKET_CHANNEL_CAPACITY);
    let stats = Arc::new(CaptureStats::new());

    let handle = spawn_capture_thread(
        source,
        tx,
        Arc::clone(&stats),
        stop,
        config.backpressure_policy,
    );

    let mut ring = Box::new(RingBuffer::new(
        config.ring_max_age_ns,
        config.ring_max_bytes,
    ));
    let mut decoded_packets: u64 = 0;
    let mut decode_errors: u64 = 0;

    for raw in rx.iter() {
        stats.processed_packets.fetch_add(1, Ordering::Relaxed);
        ring.push(raw.clone());
        match dissect_packet(&raw) {
            Ok(decoded) => {
                decoded_packets = decoded_packets.saturating_add(1);
                on_packet(&raw, &decoded);
            }
            Err(_) => {
                decode_errors = decode_errors.saturating_add(1);
            }
        }
    }

    let capture_res = handle
        .join()
        .map_err(|_| PipelineError::CaptureThreadPanicked)?;
    capture_res?;

    Ok(PipelineReport {
        stats: stats.snapshot(),
        decoded_packets,
        decode_errors,
        ring_buffered_packets: ring.len(),
        ring_buffered_bytes: ring.current_bytes(),
    })
}

pub fn replay_pcap_summary(path: &Path) -> Result<PipelineReport, PipelineError> {
    let source = Box::new(OfflinePcapSource::from_path(path)?);
    let stop = Arc::new(AtomicBool::new(false));
    run_source_pipeline(source, PipelineConfig::default(), stop, |_raw, _decoded| {})
}

#[derive(Debug, Clone)]
pub struct ProtocolReplayReport {
    pub pipeline: PipelineReport,
    pub analyses: Vec<PacketAnalysis>,
    pub tls_sessions: Vec<TlsFlowAudit>,
    pub reassembly_stats: ReassemblyStats,
}

pub fn replay_pcap_with_protocol_analysis(
    path: &Path,
) -> Result<ProtocolReplayReport, PipelineError> {
    let source = Box::new(OfflinePcapSource::from_path(path)?);
    let stop = Arc::new(AtomicBool::new(false));
    let mut analyzer = Box::new(ProtocolAnalyzer::new(ReassemblerConfig::default()));
    let mut analyses = Vec::new();

    let pipeline =
        run_source_pipeline(source, PipelineConfig::default(), stop, |_raw, decoded| {
            let analysis = analyzer.process_packet(decoded.clone());
            analyses.push(analysis);
        })?;

    let tls_sessions = analyzer.pqc_auditor.sessions().cloned().collect();
    let reassembly_stats = analyzer.reassembler.stats();

    Ok(ProtocolReplayReport {
        pipeline,
        analyses,
        tls_sessions,
        reassembly_stats,
    })
}

#[derive(Clone)]
pub struct FullAnalysisOptions {
    pub config: Config,
    pub is_live: bool,
    pub enable_evidence_slicer: bool,
    pub evidence_dir: PathBuf,
    pub sqlite_path: Option<PathBuf>,
    pub jsonl_path: Option<PathBuf>,
    pub json_report_path: Option<PathBuf>,
    pub display_filter: Option<DisplayFilter>,
    pub display_filter_expr: Option<String>,
    pub source_label: Option<String>,
    pub attributor: Option<Arc<dyn ProcessAttributor>>,
    pub backpressure_policy: BackpressurePolicy,
    pub enable_active_probes: bool,
    pub web_enabled: bool,
    pub web_port: u16,
    pub mmdb_paths: Vec<PathBuf>,
}

impl fmt::Debug for FullAnalysisOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FullAnalysisOptions")
            .field("is_live", &self.is_live)
            .field("enable_evidence_slicer", &self.enable_evidence_slicer)
            .field("evidence_dir", &self.evidence_dir)
            .field("sqlite_path", &self.sqlite_path)
            .field("jsonl_path", &self.jsonl_path)
            .field("json_report_path", &self.json_report_path)
            .field("display_filter_expr", &self.display_filter_expr)
            .field("source_label", &self.source_label)
            .field("has_custom_attributor", &self.attributor.is_some())
            .field("backpressure_policy", &self.backpressure_policy)
            .field("enable_active_probes", &self.enable_active_probes)
            .field("web_enabled", &self.web_enabled)
            .field("web_port", &self.web_port)
            .field("mmdb_paths", &self.mmdb_paths)
            .finish()
    }
}

impl Default for FullAnalysisOptions {
    fn default() -> Self {
        Self {
            config: Config::default(),
            is_live: false,
            enable_evidence_slicer: true,
            evidence_dir: PathBuf::from("./evidence"),
            sqlite_path: None,
            jsonl_path: None,
            json_report_path: None,
            display_filter: None,
            display_filter_expr: None,
            source_label: None,
            attributor: None,
            backpressure_policy: BackpressurePolicy::Block,
            enable_active_probes: false,
            web_enabled: false,
            web_port: 7878,
            mmdb_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSessionSummary {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    pub status: PqcAuditStatus,
    pub negotiated_group: Option<String>,
    pub hrr_seen: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PqcPostureSummary {
    pub total_sessions: usize,
    pub pqc_protected: usize,
    pub pqc_downgrade: usize,
    pub classical_only: usize,
    pub obsolete_draft_pqc: usize,
    pub pending: usize,
    pub hrr_count: usize,
}

impl PqcPostureSummary {
    pub fn has_non_pqc_risk(&self) -> bool {
        self.pqc_downgrade > 0 || self.classical_only > 0 || self.obsolete_draft_pqc > 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullPipelineReport {
    pub captured_packets: u64,
    pub decoded_packets: u64,
    pub decode_errors: u64,
    pub dropped_packets: u64,
    pub filtered_packets: u64,
    pub alerts: Vec<IncidentStoryboard>,
    pub tls_sessions: Vec<TlsSessionSummary>,
    pub pqc_summary: PqcPostureSummary,
    pub evidence_files: Vec<String>,
    pub storage_batch_flushes: u64,
    pub storage_committed_ops: u64,
}

fn attach_completed_slices(
    slices: Vec<CompletedSlice>,
    storyboards: &mut HashMap<u64, IncidentStoryboard>,
    storage: &StorageDispatcher,
    evidence_files: &mut Vec<String>,
) {
    for slice in slices {
        let path_str = slice.path.to_string_lossy().into_owned();
        evidence_files.push(path_str.clone());
        if let Some(sb) = storyboards.get_mut(&slice.alert_id) {
            sb.attach_evidence(path_str.clone());
            let sb_json = serde_json::to_string(sb).unwrap_or_default();
            storage.send(SinkCommand::AttachEvidence {
                alert_id: slice.alert_id,
                evidence_pcap: path_str,
                summary_line: sb.summary_line.clone(),
                storyboard_json: sb_json,
            });
        }
    }
}

fn format_tls_ver_opt(ver: Option<u16>) -> Option<String> {
    ver.map(|v| match v {
        0x0304 => "TLS 1.3".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        0x0300 => "SSL 3.0".to_string(),
        other => format!("TLS {other:#06x}"),
    })
}

fn collect_pqc_telemetry(
    auditor: &PqcAuditor,
) -> (
    PqcPostureSummary,
    Vec<TlsSessionSummary>,
    Vec<UiTlsSession>,
    usize,
) {
    let mut pqc_summary = PqcPostureSummary::default();
    let mut sessions: Vec<&TlsFlowAudit> = auditor.sessions().collect();
    sessions.sort_by(|a, b| {
        a.last_seen_ns
            .cmp(&b.last_seen_ns)
            .then_with(|| a.flow_c2s.dst_port.cmp(&b.flow_c2s.dst_port))
    });

    let mut summaries = Vec::with_capacity(sessions.len());
    let mut ui_sessions = Vec::with_capacity(sessions.len().min(MAX_UI_TLS_SESSIONS));
    let mut hrr_downgrades = 0usize;

    for s in sessions {
        pqc_summary.total_sessions = pqc_summary.total_sessions.saturating_add(1);
        match s.status {
            PqcAuditStatus::PqcProtected => {
                pqc_summary.pqc_protected = pqc_summary.pqc_protected.saturating_add(1)
            }
            PqcAuditStatus::PqcDowngrade => {
                pqc_summary.pqc_downgrade = pqc_summary.pqc_downgrade.saturating_add(1)
            }
            PqcAuditStatus::ClassicalOnly => {
                pqc_summary.classical_only = pqc_summary.classical_only.saturating_add(1)
            }
            PqcAuditStatus::ObsoleteDraftPqc => {
                pqc_summary.obsolete_draft_pqc = pqc_summary.obsolete_draft_pqc.saturating_add(1)
            }
            PqcAuditStatus::Pending => pqc_summary.pending = pqc_summary.pending.saturating_add(1),
        }
        if s.hrr_seen {
            pqc_summary.hrr_count = pqc_summary.hrr_count.saturating_add(1);
            if s.status == PqcAuditStatus::PqcDowngrade {
                hrr_downgrades = hrr_downgrades.saturating_add(1);
            }
        }
        let summary = TlsSessionSummary {
            src_ip: s.flow_c2s.src_ip,
            dst_ip: s.flow_c2s.dst_ip,
            dst_port: s.flow_c2s.dst_port,
            sni: s.sni.clone(),
            ja4: s.ja4.as_ref().map(|j| j.ja4.clone()),
            status: s.status,
            negotiated_group: s
                .negotiated_group
                .map(|g| format!("{} ({g:#06x})", named_group_name(g))),
            hrr_seen: s.hrr_seen,
        };
        if ui_sessions.len() < MAX_UI_TLS_SESSIONS {
            ui_sessions.push(UiTlsSession {
                summary: summary.clone(),
                tls_version: format_tls_ver_opt(s.negotiated_tls_version.or(s.client_tls_version)),
                ja4_raw: s.ja4.as_ref().map(|j| j.ja4_raw.clone()),
                offered_groups: s
                    .client_offered_groups
                    .iter()
                    .map(|&g| format!("{} ({g:#06x})", named_group_name(g)))
                    .collect(),
            });
        }
        summaries.push(summary);
    }

    (pqc_summary, summaries, ui_sessions, hrr_downgrades)
}

#[allow(clippy::too_many_arguments)]
fn build_ui_snapshot(
    source_label: &str,
    is_live: bool,
    capture_finished: bool,
    web_url: Option<String>,
    stats: &CaptureStats,
    decoded_packets: u64,
    decode_errors: u64,
    pps_history: &VecDeque<u64>,
    current_pps: u64,
    ui_packets: &VecDeque<PacketRowSnapshot>,
    alert_order: &[u64],
    storyboards: &HashMap<u64, IncidentStoryboard>,
    correlation: &CorrelationHub,
    proto_analyzer: &ProtocolAnalyzer,
    alert_engine: &AlertEngine,
) -> UiSnapshot {
    let snap = stats.snapshot();
    let (pqc_summary, _, tls_sessions, hrr_downgrade_count) =
        collect_pqc_telemetry(&proto_analyzer.pqc_auditor);

    let start_alert = alert_order.len().saturating_sub(MAX_UI_ALERTS);
    let alerts: Vec<IncidentStoryboard> = alert_order
        .get(start_alert..)
        .unwrap_or(&[])
        .iter()
        .filter_map(|id| storyboards.get(id).cloned())
        .collect();

    let beacons: Vec<BeaconSnapshotRow> = alert_engine
        .rules
        .beacon_tracker
        .evaluations()
        .into_iter()
        .take(MAX_UI_BEACONS)
        .map(|eval| {
            let domain = correlation
                .lookup_domain(eval.tuple.src_ip, eval.tuple.dst_ip)
                .or_else(|| {
                    correlation.lookup_tls_sni(
                        eval.tuple.src_ip,
                        eval.tuple.dst_ip,
                        eval.tuple.dst_port,
                    )
                });
            BeaconSnapshotRow { eval, domain }
        })
        .collect();

    let flows = correlation.top_flows(MAX_UI_FLOWS);
    let flow_traces = correlation.traces_for_flows(&flows);
    let topology = correlation.topology_snapshot();

    UiSnapshot {
        source_label: source_label.to_string(),
        is_live,
        capture_finished,
        captured_packets: snap.captured_packets,
        decoded_packets,
        decode_errors,
        dropped_packets: snap.dropped_packets,
        total_flows: correlation.flow_count(),
        active_alerts: alert_order.len(),
        pps_history: pps_history.iter().copied().collect(),
        current_pps,
        packets: ui_packets.iter().cloned().collect(),
        alerts,
        flows,
        tls_sessions,
        pqc_summary,
        hrr_downgrade_count,
        beacons,
        flow_traces,
        topology,
        web_url,
    }
}

pub fn run_full_source_pipeline(
    source: Box<dyn PacketSource>,
    options: FullAnalysisOptions,
    stop: Arc<AtomicBool>,
) -> Result<FullPipelineReport, PipelineError> {
    run_full_source_pipeline_with_ui(source, options, stop, None)
}

pub fn run_full_source_pipeline_with_ui(
    source: Box<dyn PacketSource>,
    options: FullAnalysisOptions,
    stop: Arc<AtomicBool>,
    ui_tx: Option<Sender<UiSnapshot>>,
) -> Result<FullPipelineReport, PipelineError> {
    run_full_source_pipeline_internal(source, options, stop, ui_tx, None)
}

fn run_full_source_pipeline_internal(
    source: Box<dyn PacketSource>,
    options: FullAnalysisOptions,
    stop: Arc<AtomicBool>,
    ui_tx: Option<Sender<UiSnapshot>>,
    shared_ring: Option<Arc<Mutex<RingBuffer>>>,
) -> Result<FullPipelineReport, PipelineError> {
    let (tx, rx) = bounded::<RawPacket>(PACKET_CHANNEL_CAPACITY);
    let stats = Arc::new(CaptureStats::new());
    let attributor = options
        .attributor
        .clone()
        .unwrap_or_else(|| default_attributor(options.is_live));
    let source_label = options.source_label.clone().unwrap_or_else(|| {
        if options.is_live {
            "live".to_string()
        } else {
            "replay".to_string()
        }
    });

    let web_handle = if options.web_enabled {
        let init_snap = UiSnapshot {
            source_label: source_label.clone(),
            is_live: options.is_live,
            ..UiSnapshot::default()
        };
        let init_json = serde_json::to_string(&init_snap).unwrap_or_else(|_| "{}".to_string());
        let h = WebServerHandle::start(options.web_port, init_json, Arc::clone(&stop))?;
        if ui_tx.is_none() {
            eprintln!("Web dashboard listening at http://{}", h.addr);
        }
        Some(h)
    } else {
        None
    };
    let web_url = web_handle.as_ref().map(|h| h.addr.to_string());
    let emit_snapshots = ui_tx.is_some() || web_handle.is_some();

    let handle = spawn_capture_thread(
        source,
        tx,
        Arc::clone(&stats),
        Arc::clone(&stop),
        options.backpressure_policy,
    );

    let storage = StorageDispatcher::start(StorageWriterConfig {
        sqlite_path: options.sqlite_path.clone(),
        jsonl_path: options.jsonl_path.clone(),
        batch_interval_ms: options.config.storage.sqlite_batch_ms,
        webhook_url: options.config.storage.webhook_url.clone(),
        webhook_min_severity: options.config.storage.webhook_min_severity,
    });

    let ring_age_ns = i64::try_from(options.config.slicer.ring_max_age_secs)
        .unwrap_or(60)
        .saturating_mul(1_000_000_000);
    let mut local_ring = if shared_ring.is_none() {
        Some(Box::new(RingBuffer::new(
            ring_age_ns,
            options.config.slicer.ring_max_bytes,
        )))
    } else {
        None
    };
    let mut proto_analyzer = Box::new(ProtocolAnalyzer::new(ReassemblerConfig::default()));
    let mut correlation = Box::new(CorrelationHub::with_mmdb_paths(&options.mmdb_paths));
    correlation.set_live_os_hints(options.is_live);
    proto_analyzer.set_local_ips(correlation.local_ips().iter().copied());
    let mut alert_engine = Box::new(AlertEngine::new(options.config.clone(), options.is_live));
    let mut slicer = Box::new(EvidenceSlicer::new(
        options.evidence_dir.clone(),
        &options.config.slicer,
    ));

    let mut storyboards: HashMap<u64, IncidentStoryboard> = HashMap::new();
    let mut alert_order: Vec<u64> = Vec::new();
    let mut evidence_files: Vec<String> = Vec::new();

    let mut decoded_packets: u64 = 0;
    let mut decode_errors: u64 = 0;
    let mut filtered_packets: u64 = 0;

    let mut ui_packets: VecDeque<PacketRowSnapshot> = VecDeque::new();
    let mut base_ts_ns: Option<i64> = None;
    let mut pps_history: VecDeque<u64> = VecDeque::new();
    let mut pps_bucket_start = Instant::now();
    let mut pps_bucket_count: u64 = 0;
    let mut last_ui_emit = Instant::now();
    let ui_emit_interval = Duration::from_millis(100);

    for raw in rx.iter() {
        stats.processed_packets.fetch_add(1, Ordering::Relaxed);
        if let Some(sr) = &shared_ring {
            if let Ok(mut guard) = sr.lock() {
                guard.push(raw.clone());
            }
        } else if let Some(lr) = &mut local_ring {
            lr.push(raw.clone());
        }

        let decoded = match dissect_packet(&raw) {
            Ok(d) => {
                decoded_packets = decoded_packets.saturating_add(1);
                d
            }
            Err(_) => {
                decode_errors = decode_errors.saturating_add(1);
                continue;
            }
        };

        let done_feed = if options.enable_evidence_slicer {
            slicer.feed_packet(&raw, &decoded)
        } else {
            Vec::new()
        };
        attach_completed_slices(done_feed, &mut storyboards, &storage, &mut evidence_files);

        let analysis = proto_analyzer.process_packet(decoded);
        correlation.observe(&analysis, attributor.as_ref());

        if let Some(df) = &options.display_filter {
            if df.matches(&analysis) {
                filtered_packets = filtered_packets.saturating_add(1);
            }
        } else {
            filtered_packets = filtered_packets.saturating_add(1);
        }

        let correlated_domain = match &analysis.decoded.network {
            Some(NetworkInfo::Ip { src_ip, dst_ip, .. }) => {
                correlation.lookup_domain(*src_ip, *dst_ip)
            }
            _ => None,
        };

        let alert_events = alert_engine.process_packet(&analysis, correlated_domain.as_deref());
        let mut had_new_alert = false;

        for ev in alert_events {
            match ev {
                AlertEvent::New(active) => {
                    had_new_alert = true;
                    correlation.record_topology_alert(
                        active.candidate.src_ip,
                        active.candidate.dst_ip,
                        active.candidate.severity,
                        true,
                    );
                    if let Some(eval) = &active.candidate.beacon_eval {
                        correlation.record_beacon(eval);
                    }
                    let sb = correlation.build_storyboard(&active, attributor.as_ref());
                    let sb_json = serde_json::to_string(&sb).unwrap_or_default();
                    let rec = AlertRecord {
                        alert_id: active.alert_id,
                        rule_id: active.candidate.rule_id.clone(),
                        severity: active.candidate.severity,
                        src_ip: active.candidate.src_ip,
                        dst_ip: active.candidate.dst_ip,
                        dst_port: active.candidate.dst_port,
                        hit_count: active.hit_count,
                        first_seen_ns: active.first_seen_ns,
                        last_seen_ns: active.last_seen_ns,
                        title: active.candidate.title.clone(),
                        summary: sb.summary_line.clone(),
                        storyboard_json: sb_json,
                        evidence_pcap: None,
                    };
                    storage.send(SinkCommand::UpsertAlert(rec));

                    let need_slice = options.enable_evidence_slicer
                        && active.candidate.severity >= Severity::Warn;
                    let alert_id = active.alert_id;
                    let rule_id = active.candidate.rule_id.clone();
                    let src_ip = active.candidate.src_ip;
                    let dst_ip = active.candidate.dst_ip;
                    let trigger_ts = active.first_seen_ns;

                    storyboards.insert(alert_id, sb);
                    alert_order.push(alert_id);

                    if need_slice {
                        let evicted_slices = if let Some(sr) = &shared_ring {
                            if let Ok(guard) = sr.lock() {
                                slicer
                                    .trigger(alert_id, &rule_id, src_ip, dst_ip, trigger_ts, &guard)
                            } else {
                                Vec::new()
                            }
                        } else if let Some(lr) = &local_ring {
                            slicer.trigger(alert_id, &rule_id, src_ip, dst_ip, trigger_ts, lr)
                        } else {
                            Vec::new()
                        };
                        attach_completed_slices(
                            evicted_slices,
                            &mut storyboards,
                            &storage,
                            &mut evidence_files,
                        );
                    }
                }
                AlertEvent::Deduplicated {
                    alert_id,
                    severity,
                    hit_count,
                    last_seen_ns,
                    beacon_eval,
                    ..
                } => {
                    if let Some(eval) = &beacon_eval {
                        correlation.record_beacon(eval);
                    }
                    if let Some(sb) = storyboards.get_mut(&alert_id) {
                        correlation.record_topology_alert(sb.src_ip, sb.dst_ip, severity, false);
                        sb.severity = severity;
                        sb.hit_count = hit_count;
                        sb.last_seen_ns = last_seen_ns;
                        if let Some(eval) = &beacon_eval {
                            sb.beacon_samples = Some(eval.sample_count);
                            sb.beacon_avg_bytes = Some(eval.mean_payload_bytes);
                            sb.beacon_score = Some(eval.beacon_score);
                        }
                        sb.render_summary_line();
                        let sb_json = serde_json::to_string(sb).unwrap_or_default();
                        storage.send(SinkCommand::UpdateHit {
                            alert_id,
                            severity,
                            hit_count,
                            last_seen_ns,
                            summary_line: sb.summary_line.clone(),
                            storyboard_json: sb_json,
                        });
                    }
                }
            }
        }

        if emit_snapshots {
            let base_ts = *base_ts_ns.get_or_insert(raw.timestamp_ns);
            if ui_packets.len() >= MAX_UI_PACKETS {
                ui_packets.pop_front();
            }
            ui_packets.push_back(build_packet_row(&raw, &analysis, base_ts));

            pps_bucket_count = pps_bucket_count.saturating_add(1);
            if pps_bucket_start.elapsed() >= Duration::from_secs(1) {
                if pps_history.len() >= PPS_HISTORY_LEN {
                    pps_history.pop_front();
                }
                pps_history.push_back(pps_bucket_count);
                pps_bucket_count = 0;
                pps_bucket_start = Instant::now();
            }

            if had_new_alert || decoded_packets == 1 || last_ui_emit.elapsed() >= ui_emit_interval {
                let current_pps = pps_history
                    .back()
                    .copied()
                    .unwrap_or(pps_bucket_count)
                    .max(pps_bucket_count);
                let ui_snap = build_ui_snapshot(
                    &source_label,
                    options.is_live,
                    false,
                    web_url.clone(),
                    &stats,
                    decoded_packets,
                    decode_errors,
                    &pps_history,
                    current_pps,
                    &ui_packets,
                    &alert_order,
                    &storyboards,
                    &correlation,
                    &proto_analyzer,
                    &alert_engine,
                );
                if let Some(web) = &web_handle {
                    if let Ok(json) = serde_json::to_string(&ui_snap) {
                        web.publish_snapshot(json, ui_snap.topology.to_dot());
                    }
                }
                if let Some(tx_ui) = &ui_tx {
                    let _ = tx_ui.try_send(ui_snap);
                }
                last_ui_emit = Instant::now();
            }
        }
    }

    let remaining_slices = if options.enable_evidence_slicer {
        slicer.flush_all()
    } else {
        Vec::new()
    };
    attach_completed_slices(
        remaining_slices,
        &mut storyboards,
        &storage,
        &mut evidence_files,
    );

    let capture_res = handle
        .join()
        .map_err(|_| PipelineError::CaptureThreadPanicked)?;
    capture_res?;

    storage.flush_blocking();
    let storage_batch_flushes = storage.batch_flushes.load(Ordering::Relaxed);
    let storage_committed_ops = storage.committed_ops.load(Ordering::Relaxed);
    storage.shutdown();

    if emit_snapshots {
        if pps_bucket_count > 0 || pps_history.is_empty() {
            if pps_history.len() >= PPS_HISTORY_LEN {
                pps_history.pop_front();
            }
            pps_history.push_back(pps_bucket_count);
        }
        let current_pps = pps_history.back().copied().unwrap_or(0);
        let final_snap = build_ui_snapshot(
            &source_label,
            options.is_live,
            true,
            web_url,
            &stats,
            decoded_packets,
            decode_errors,
            &pps_history,
            current_pps,
            &ui_packets,
            &alert_order,
            &storyboards,
            &correlation,
            &proto_analyzer,
            &alert_engine,
        );
        if let Some(web) = &web_handle {
            if let Ok(json) = serde_json::to_string(&final_snap) {
                web.publish_snapshot(json, final_snap.topology.to_dot());
            }
        }
        if let Some(tx_ui) = &ui_tx {
            let _ = tx_ui.send_timeout(final_snap, Duration::from_millis(500));
        }
    }
    drop(web_handle);

    let alerts: Vec<IncidentStoryboard> = alert_order
        .into_iter()
        .filter_map(|id| storyboards.remove(&id))
        .collect();

    let (pqc_summary, tls_sessions, _, _) = collect_pqc_telemetry(&proto_analyzer.pqc_auditor);

    let snap = stats.snapshot();
    let report = FullPipelineReport {
        captured_packets: snap.captured_packets,
        decoded_packets,
        decode_errors,
        dropped_packets: snap.dropped_packets,
        filtered_packets,
        alerts,
        tls_sessions,
        pqc_summary,
        evidence_files,
        storage_batch_flushes,
        storage_committed_ops,
    };

    if let Some(json_path) = &options.json_report_path {
        if let Some(parent) = json_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let body = serde_json::to_string_pretty(&report)?;
        fs::write(json_path, body)?;
    }

    Ok(report)
}

pub fn run_tui_pipeline(
    source: Box<dyn PacketSource>,
    options: FullAnalysisOptions,
    stop: Arc<AtomicBool>,
) -> Result<FullPipelineReport, PipelineError> {
    let (ui_tx, ui_rx) = bounded::<UiSnapshot>(4);
    let initial_snapshot = UiSnapshot {
        source_label: options.source_label.clone().unwrap_or_else(|| {
            if options.is_live {
                "live".to_string()
            } else {
                "replay".to_string()
            }
        }),
        is_live: options.is_live,
        ..UiSnapshot::default()
    };
    let initial_filter = options
        .display_filter_expr
        .as_ref()
        .zip(options.display_filter.clone())
        .map(|(expr, df)| (expr.clone(), df));

    let ring_age_ns = i64::try_from(options.config.slicer.ring_max_age_secs)
        .unwrap_or(60)
        .saturating_mul(1_000_000_000);
    let shared_ring = Arc::new(Mutex::new(RingBuffer::new(
        ring_age_ns,
        options.config.slicer.ring_max_bytes,
    )));
    let evidence_dir = options.evidence_dir.clone();
    let enable_active_probes = options.enable_active_probes;

    let analyzer_stop = Arc::clone(&stop);
    let analyzer_ring = Arc::clone(&shared_ring);
    let analyzer_handle = std::thread::Builder::new()
        .name("pktwatch-analyzer".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            run_full_source_pipeline_internal(
                source,
                options,
                analyzer_stop,
                Some(ui_tx),
                Some(analyzer_ring),
            )
        })
        .map_err(PipelineError::Io)?;

    let ui_res = ui::run_tui_event_loop(
        ui_rx,
        initial_snapshot,
        initial_filter,
        evidence_dir,
        enable_active_probes,
        Some(shared_ring),
        Arc::clone(&stop),
    );
    stop.store(true, Ordering::Relaxed);

    let pipeline_res = analyzer_handle
        .join()
        .map_err(|_| PipelineError::AnalyzerThreadPanicked)?;

    ui_res?;
    pipeline_res
}

pub fn run_full_replay(
    pcap_path: &Path,
    options: FullAnalysisOptions,
) -> Result<FullPipelineReport, PipelineError> {
    let source = Box::new(OfflinePcapSource::from_path(pcap_path)?);
    let stop = Arc::new(AtomicBool::new(false));
    run_full_source_pipeline(source, options, stop)
}
