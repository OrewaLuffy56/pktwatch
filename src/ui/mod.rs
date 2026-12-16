pub mod picker;
pub mod views;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use chrono::DateTime;
use crossbeam_channel::Receiver;
use crossterm::cursor::Show;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::capture::{LinkType, RawPacket};
use crate::config::{DisplayFilter, PacketFilterTarget};
use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::http::HttpKind;
use crate::decode::pqc::{named_group_name, PqcAuditStatus};
use crate::decode::{L4Proto, NetworkInfo, TransportInfo};
use crate::detect::beacon::BeaconEvaluation;
use crate::incident::storyboard::IncidentStoryboard;
use crate::incident::TrackedFlow;
use crate::{PqcPostureSummary, TlsSessionSummary};

pub const MAX_UI_PACKETS: usize = 1_000;
pub const MAX_UI_RAW_BYTES: usize = 1_536;
pub const MAX_UI_ALERTS: usize = 500;
pub const MAX_UI_FLOWS: usize = 300;
pub const MAX_UI_TLS_SESSIONS: usize = 500;
pub const MAX_UI_BEACONS: usize = 300;
pub const PPS_HISTORY_LEN: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Packets = 0,
    Alerts = 1,
    Flows = 2,
    Pqc = 3,
    Beacons = 4,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Tab::Packets,
        Tab::Alerts,
        Tab::Flows,
        Tab::Pqc,
        Tab::Beacons,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Packets => "1 Packets",
            Self::Alerts => "2 Alerts & Storyboards",
            Self::Flows => "3 Flows & Top Talkers",
            Self::Pqc => "4 PQC TLS Posture",
            Self::Beacons => "5 Beacon Monitor",
        }
    }

    pub fn short_title(self) -> &'static str {
        match self {
            Self::Packets => "1 Pkts",
            Self::Alerts => "2 Alerts",
            Self::Flows => "3 Flows",
            Self::Pqc => "4 PQC",
            Self::Beacons => "5 Beacons",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Packets => Self::Alerts,
            Self::Alerts => Self::Flows,
            Self::Flows => Self::Pqc,
            Self::Pqc => Self::Beacons,
            Self::Beacons => Self::Packets,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Packets => Self::Beacons,
            Self::Alerts => Self::Packets,
            Self::Flows => Self::Alerts,
            Self::Pqc => Self::Flows,
            Self::Beacons => Self::Pqc,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProtocolLayerNode {
    pub title: String,
    pub byte_range: Option<(usize, usize)>,
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct PacketRowSnapshot {
    pub index: u64,
    pub timestamp_ns: i64,
    pub time_display: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub len: u32,
    pub info: String,
    pub pqc_status: Option<PqcAuditStatus>,
    pub has_alert_signal: bool,
    pub raw_bytes: Vec<u8>,
    pub layers: Vec<ProtocolLayerNode>,
    pub filter_target: PacketFilterTarget,
}

#[derive(Debug, Clone)]
pub struct UiTlsSession {
    pub summary: TlsSessionSummary,
    pub tls_version: Option<String>,
    pub ja4_raw: Option<String>,
    pub offered_groups: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BeaconSnapshotRow {
    pub eval: BeaconEvaluation,
    pub domain: Option<String>,
}

pub struct PqcSniGroup<'a> {
    pub sni: &'a str,
    pub server: String,
    pub status: PqcAuditStatus,
    pub group: &'a str,
    pub hrr_count: usize,
    pub sessions: usize,
    pub ja4: &'a str,
    pub sample: &'a UiTlsSession,
}

pub fn group_pqc_sessions(sessions: &[UiTlsSession]) -> Vec<PqcSniGroup<'_>> {
    let mut grouped: BTreeMap<(String, u16, String, String), PqcSniGroup<'_>> = BTreeMap::new();
    for s in sessions {
        let sni = s.summary.sni.as_deref().unwrap_or("-");
        let group = s.summary.negotiated_group.as_deref().unwrap_or("-");
        let key = (
            sni.to_string(),
            s.summary.dst_port,
            s.summary.status.to_string(),
            group.to_string(),
        );
        let entry = grouped.entry(key).or_insert_with(|| PqcSniGroup {
            sni,
            server: format!("{}:{}", s.summary.dst_ip, s.summary.dst_port),
            status: s.summary.status,
            group,
            hrr_count: 0,
            sessions: 0,
            ja4: s.summary.ja4.as_deref().unwrap_or("-"),
            sample: s,
        });
        entry.sessions = entry.sessions.saturating_add(1);
        if s.summary.hrr_seen {
            entry.hrr_count = entry.hrr_count.saturating_add(1);
        }
    }
    grouped.into_values().collect()
}

#[derive(Debug, Clone, Default)]
pub struct UiSnapshot {
    pub source_label: String,
    pub is_live: bool,
    pub capture_finished: bool,
    pub captured_packets: u64,
    pub decoded_packets: u64,
    pub decode_errors: u64,
    pub dropped_packets: u64,
    pub total_flows: usize,
    pub active_alerts: usize,
    pub pps_history: Vec<u64>,
    pub current_pps: u64,
    pub packets: Vec<PacketRowSnapshot>,
    pub alerts: Vec<IncidentStoryboard>,
    pub flows: Vec<TrackedFlow>,
    pub tls_sessions: Vec<UiTlsSession>,
    pub pqc_summary: PqcPostureSummary,
    pub hrr_downgrade_count: usize,
    pub beacons: Vec<BeaconSnapshotRow>,
}

pub struct AppState {
    pub active_tab: Tab,
    pub snapshot: UiSnapshot,
    pub paused: bool,
    pub should_quit: bool,

    pub selected_packet: usize,
    pub selected_layer: usize,
    pub expanded_layers: HashSet<usize>,
    pub packet_detail_visible: bool,

    pub selected_alert: usize,
    pub alert_detail_expanded: bool,

    pub selected_flow: usize,
    pub flow_detail_expanded: bool,
    pub flow_sort_by_packets: bool,

    pub selected_pqc: usize,
    pub pqc_detail_expanded: bool,

    pub selected_beacon: usize,
    pub beacon_detail_expanded: bool,

    pub filter_editing: bool,
    pub filter_input: String,
    pub filter_error: Option<String>,
    pub active_filter_expr: Option<String>,
    pub active_filter: Option<DisplayFilter>,
}

impl AppState {
    pub fn new(
        initial_snapshot: UiSnapshot,
        initial_filter: Option<(String, DisplayFilter)>,
    ) -> Self {
        let mut expanded_layers = HashSet::new();
        expanded_layers.insert(3);
        expanded_layers.insert(4);
        let (active_filter_expr, active_filter, filter_input) = match initial_filter {
            Some((expr, df)) => (Some(expr.clone()), Some(df), expr),
            None => (None, None, String::new()),
        };

        Self {
            active_tab: Tab::Packets,
            snapshot: initial_snapshot,
            paused: false,
            should_quit: false,
            selected_packet: 0,
            selected_layer: 0,
            expanded_layers,
            packet_detail_visible: true,
            selected_alert: 0,
            alert_detail_expanded: false,
            selected_flow: 0,
            flow_detail_expanded: false,
            flow_sort_by_packets: false,
            selected_pqc: 0,
            pqc_detail_expanded: false,
            selected_beacon: 0,
            beacon_detail_expanded: false,
            filter_editing: false,
            filter_input,
            filter_error: None,
            active_filter_expr,
            active_filter,
        }
    }

    pub fn apply_snapshot(&mut self, incoming: UiSnapshot) {
        if self.paused {
            // Keep header counters and rate sparkline live while freezing scroll/list inspection.
            self.snapshot.capture_finished = incoming.capture_finished;
            self.snapshot.captured_packets = incoming.captured_packets;
            self.snapshot.decoded_packets = incoming.decoded_packets;
            self.snapshot.decode_errors = incoming.decode_errors;
            self.snapshot.dropped_packets = incoming.dropped_packets;
            self.snapshot.total_flows = incoming.total_flows;
            self.snapshot.active_alerts = incoming.active_alerts;
            self.snapshot.pps_history = incoming.pps_history;
            self.snapshot.current_pps = incoming.current_pps;
            return;
        }
        let follow_tail = self.snapshot.is_live
            && !self.snapshot.capture_finished
            && self.selected_packet.saturating_add(1) >= self.filtered_packet_indices().len();

        self.snapshot = incoming;
        if follow_tail {
            let count = self.filtered_packet_indices().len();
            self.selected_packet = count.saturating_sub(1);
        }
        self.clamp_selections();
    }

    pub fn filtered_packet_indices(&self) -> Vec<usize> {
        match &self.active_filter {
            None => (0..self.snapshot.packets.len()).collect(),
            Some(df) => self
                .snapshot
                .packets
                .iter()
                .enumerate()
                .filter_map(|(i, p)| df.matches_target(&p.filter_target).then_some(i))
                .collect(),
        }
    }

    pub fn sorted_flow_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.snapshot.flows.len()).collect();
        indices.sort_by(|&a, &b| {
            let fa = self.snapshot.flows.get(a);
            let fb = self.snapshot.flows.get(b);
            match (fa, fb) {
                (Some(fa), Some(fb)) => {
                    if self.flow_sort_by_packets {
                        fb.packets
                            .cmp(&fa.packets)
                            .then_with(|| fb.bytes.cmp(&fa.bytes))
                    } else {
                        fb.bytes
                            .cmp(&fa.bytes)
                            .then_with(|| fb.packets.cmp(&fa.packets))
                    }
                }
                _ => std::cmp::Ordering::Equal,
            }
        });
        indices
    }

    pub fn clamp_selections(&mut self) {
        let pkt_len = self.filtered_packet_indices().len();
        if pkt_len == 0 {
            self.selected_packet = 0;
            self.selected_layer = 0;
        } else {
            self.selected_packet = self.selected_packet.min(pkt_len.saturating_sub(1));
            if let Some(&real_idx) = self.filtered_packet_indices().get(self.selected_packet) {
                if let Some(pkt) = self.snapshot.packets.get(real_idx) {
                    if pkt.layers.is_empty() {
                        self.selected_layer = 0;
                    } else {
                        self.selected_layer =
                            self.selected_layer.min(pkt.layers.len().saturating_sub(1));
                    }
                }
            }
        }

        if self.snapshot.alerts.is_empty() {
            self.selected_alert = 0;
        } else {
            self.selected_alert = self
                .selected_alert
                .min(self.snapshot.alerts.len().saturating_sub(1));
        }

        if self.snapshot.flows.is_empty() {
            self.selected_flow = 0;
        } else {
            self.selected_flow = self
                .selected_flow
                .min(self.snapshot.flows.len().saturating_sub(1));
        }

        let pqc_len = group_pqc_sessions(&self.snapshot.tls_sessions).len();
        if pqc_len == 0 {
            self.selected_pqc = 0;
        } else {
            self.selected_pqc = self.selected_pqc.min(pqc_len.saturating_sub(1));
        }

        if self.snapshot.beacons.is_empty() {
            self.selected_beacon = 0;
        } else {
            self.selected_beacon = self
                .selected_beacon
                .min(self.snapshot.beacons.len().saturating_sub(1));
        }
    }

    fn current_list_len(&self) -> usize {
        match self.active_tab {
            Tab::Packets => self.filtered_packet_indices().len(),
            Tab::Alerts => self.snapshot.alerts.len(),
            Tab::Flows => self.snapshot.flows.len(),
            Tab::Pqc => group_pqc_sessions(&self.snapshot.tls_sessions).len(),
            Tab::Beacons => self.snapshot.beacons.len(),
        }
    }

    fn current_selection_mut(&mut self) -> &mut usize {
        match self.active_tab {
            Tab::Packets => &mut self.selected_packet,
            Tab::Alerts => &mut self.selected_alert,
            Tab::Flows => &mut self.selected_flow,
            Tab::Pqc => &mut self.selected_pqc,
            Tab::Beacons => &mut self.selected_beacon,
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.current_list_len();
        if len == 0 {
            *self.current_selection_mut() = 0;
            return;
        }
        let max_idx = len.saturating_sub(1);
        let sel = self.current_selection_mut();
        if delta < 0 {
            *sel = sel.saturating_sub(delta.unsigned_abs());
        } else {
            *sel = sel.saturating_add(delta as usize).min(max_idx);
        }
        if self.active_tab == Tab::Packets {
            self.clamp_selections();
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.filter_editing {
            match key.code {
                KeyCode::Esc => {
                    self.filter_editing = false;
                    self.filter_error = None;
                    self.filter_input = self.active_filter_expr.clone().unwrap_or_default();
                }
                KeyCode::Enter => {
                    let trimmed = self.filter_input.trim().to_string();
                    if trimmed.is_empty() {
                        self.active_filter = None;
                        self.active_filter_expr = None;
                        self.filter_error = None;
                        self.filter_editing = false;
                        self.selected_packet = 0;
                        self.clamp_selections();
                    } else {
                        match DisplayFilter::parse(&trimmed) {
                            Ok(df) => {
                                self.active_filter = Some(df);
                                self.active_filter_expr = Some(trimmed);
                                self.filter_error = None;
                                self.filter_editing = false;
                                self.selected_packet = 0;
                                self.clamp_selections();
                            }
                            Err(err) => {
                                self.filter_error = Some(err);
                            }
                        }
                    }
                }
                KeyCode::Backspace => {
                    self.filter_input.pop();
                    self.filter_error = None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.filter_input.push(c);
                    self.filter_error = None;
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('1') => self.active_tab = Tab::Packets,
            KeyCode::Char('2') => self.active_tab = Tab::Alerts,
            KeyCode::Char('3') => self.active_tab = Tab::Flows,
            KeyCode::Char('4') => self.active_tab = Tab::Pqc,
            KeyCode::Char('5') => self.active_tab = Tab::Beacons,
            KeyCode::Tab => self.active_tab = self.active_tab.next(),
            KeyCode::BackTab => self.active_tab = self.active_tab.prev(),
            KeyCode::Char('/') => {
                self.filter_editing = true;
                self.filter_error = None;
                self.filter_input = self.active_filter_expr.clone().unwrap_or_default();
            }
            KeyCode::Char(' ') => {
                self.paused = !self.paused;
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Home | KeyCode::Char('g') => {
                *self.current_selection_mut() = 0;
                self.clamp_selections();
            }
            KeyCode::End | KeyCode::Char('G') => {
                let len = self.current_list_len();
                *self.current_selection_mut() = len.saturating_sub(1);
                self.clamp_selections();
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if self.active_tab == Tab::Packets {
                    self.selected_layer = self.selected_layer.saturating_sub(1);
                }
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if self.active_tab == Tab::Packets {
                    let max_layer = self
                        .filtered_packet_indices()
                        .get(self.selected_packet)
                        .and_then(|&idx| self.snapshot.packets.get(idx))
                        .map_or(0, |p| p.layers.len().saturating_sub(1));
                    self.selected_layer = self.selected_layer.saturating_add(1).min(max_layer);
                }
            }
            KeyCode::Char('s') => {
                if self.active_tab == Tab::Flows {
                    self.flow_sort_by_packets = !self.flow_sort_by_packets;
                }
            }
            KeyCode::Char('e') => {
                if self.active_tab == Tab::Packets {
                    self.packet_detail_visible = !self.packet_detail_visible;
                }
            }
            KeyCode::Enter => match self.active_tab {
                Tab::Packets => {
                    if !self.packet_detail_visible {
                        self.packet_detail_visible = true;
                    } else if self.expanded_layers.contains(&self.selected_layer) {
                        self.expanded_layers.remove(&self.selected_layer);
                    } else {
                        self.expanded_layers.insert(self.selected_layer);
                    }
                }
                Tab::Alerts => self.alert_detail_expanded = !self.alert_detail_expanded,
                Tab::Flows => self.flow_detail_expanded = !self.flow_detail_expanded,
                Tab::Pqc => self.pqc_detail_expanded = !self.pqc_detail_expanded,
                Tab::Beacons => self.beacon_detail_expanded = !self.beacon_detail_expanded,
            },
            _ => {}
        }
    }
}

pub fn format_timestamp(ts_ns: i64, base_ts_ns: i64) -> String {
    if ts_ns >= 1_000_000_000_000_000_000 {
        let dt = DateTime::from_timestamp_nanos(ts_ns);
        return dt.format("%H:%M:%S%.3f").to_string();
    }
    let delta_ns = ts_ns.saturating_sub(base_ts_ns);
    let secs = (delta_ns as f64) / 1_000_000_000.0;
    format!("{secs:+.3}s")
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}K", (bytes as f64) / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1}M", (bytes as f64) / (1024.0 * 1024.0))
    } else {
        format!("{:.2}G", (bytes as f64) / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn format_rtt(rtt_ns: Option<i64>) -> String {
    match rtt_ns {
        None => "-".to_string(),
        Some(ns) if ns < 1_000 => format!("{ns}ns"),
        Some(ns) if ns < 1_000_000 => format!("{:.0}us", (ns as f64) / 1_000.0),
        Some(ns) => format!("{:.2}ms", (ns as f64) / 1_000_000.0),
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn format_tcp_flags(flags: crate::decode::TcpFlags) -> String {
    let mut parts = Vec::new();
    if flags.syn {
        parts.push("SYN");
    }
    if flags.ack {
        parts.push("ACK");
    }
    if flags.fin {
        parts.push("FIN");
    }
    if flags.rst {
        parts.push("RST");
    }
    if flags.psh {
        parts.push("PSH");
    }
    if flags.urg {
        parts.push("URG");
    }
    if parts.is_empty() {
        "NONE".to_string()
    } else {
        parts.join("|")
    }
}

fn compute_layer_offsets(raw: &RawPacket, analysis: &PacketAnalysis) -> (usize, usize, usize) {
    let data = &raw.data;
    let vlan_bytes = analysis.decoded.vlan_ids.len().saturating_mul(4);
    let l2_len = match raw.link_type {
        LinkType::Ethernet => 14usize.saturating_add(vlan_bytes),
        LinkType::LinuxSll => 16usize.saturating_add(vlan_bytes),
        LinkType::LinuxSll2 => 20usize.saturating_add(vlan_bytes),
        LinkType::RawIp => 0,
        LinkType::Other(_) => 0,
    }
    .min(data.len());

    let l3_len = match &analysis.decoded.network {
        Some(NetworkInfo::Arp(_)) => 28usize.min(data.len().saturating_sub(l2_len)),
        Some(NetworkInfo::Ip { version: 4, .. }) => {
            let ihl = data
                .get(l2_len)
                .map(|b| usize::from(b & 0x0F).saturating_mul(4))
                .unwrap_or(20);
            ihl.max(20).min(data.len().saturating_sub(l2_len))
        }
        Some(NetworkInfo::Ip { version: 6, .. }) => 40usize.min(data.len().saturating_sub(l2_len)),
        _ => 0,
    };
    let l3_end = l2_len.saturating_add(l3_len).min(data.len());

    let l4_len = match &analysis.decoded.transport {
        Some(TransportInfo::Tcp(t)) => usize::from(t.data_offset).saturating_mul(4).max(20),
        Some(TransportInfo::Udp(_)) => 8,
        Some(TransportInfo::Icmp) => 8,
        _ => 0,
    }
    .min(data.len().saturating_sub(l3_end));
    let l4_end = l3_end.saturating_add(l4_len).min(data.len());

    (l2_len, l3_end, l4_end)
}

pub fn build_packet_row(
    raw: &RawPacket,
    analysis: &PacketAnalysis,
    base_ts_ns: i64,
) -> PacketRowSnapshot {
    let time_display = format_timestamp(raw.timestamp_ns, base_ts_ns);
    let (l2_end, l3_end, l4_end) = compute_layer_offsets(raw, analysis);
    let raw_cap = raw.data.len().min(MAX_UI_RAW_BYTES);
    let raw_bytes = raw.data.get(..raw_cap).unwrap_or(&[]).to_vec();
    let clamp_range = |a: usize, b: usize| -> Option<(usize, usize)> {
        let start = a.min(raw_cap);
        let end = b.min(raw_cap);
        (end > start).then_some((start, end))
    };

    let (src, dst) = match (&analysis.decoded.network, &analysis.decoded.transport) {
        (Some(NetworkInfo::Arp(arp)), _) => (arp.sender_ip.to_string(), arp.target_ip.to_string()),
        (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Tcp(t))) => (
            format!("{src_ip}:{}", t.src_port),
            format!("{dst_ip}:{}", t.dst_port),
        ),
        (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Udp(u))) => (
            format!("{src_ip}:{}", u.src_port),
            format!("{dst_ip}:{}", u.dst_port),
        ),
        (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), _) => {
            (src_ip.to_string(), dst_ip.to_string())
        }
        _ => (
            analysis
                .decoded
                .src_mac
                .map(format_mac)
                .unwrap_or_else(|| "-".to_string()),
            analysis
                .decoded
                .dst_mac
                .map(format_mac)
                .unwrap_or_else(|| "-".to_string()),
        ),
    };

    let mut proto = match (&analysis.decoded.network, &analysis.decoded.transport) {
        (Some(NetworkInfo::Arp(_)), _) => "ARP".to_string(),
        (_, Some(TransportInfo::Tcp(_))) => "TCP".to_string(),
        (_, Some(TransportInfo::Udp(_))) => "UDP".to_string(),
        (_, Some(TransportInfo::Icmp)) => "ICMP".to_string(),
        (
            Some(NetworkInfo::Ip {
                proto: L4Proto::Other(n),
                ..
            }),
            _,
        ) => format!("IP({n})"),
        _ => "RAW".to_string(),
    };

    let mut pqc_status = None;
    let mut has_alert_signal = analysis.tcp_health.retransmission
        || analysis.tcp_health.out_of_order
        || matches!(
            &analysis.decoded.transport,
            Some(TransportInfo::Tcp(t)) if t.flags.is_xmas() || t.flags.is_null()
        );

    let mut app_infos: Vec<String> = Vec::new();
    for ev in &analysis.app_events {
        match ev {
            AppEvent::Dns(dns) => {
                proto = "DNS".to_string();
                let qnames: Vec<&str> = dns.questions.iter().map(|q| q.name.as_str()).collect();
                let kind = if dns.is_response { "Resp" } else { "Query" };
                app_infos.push(format!("DNS {kind} {}", qnames.join(",")));
            }
            AppEvent::Http { message, .. } => {
                proto = "HTTP".to_string();
                let headline = match &message.kind {
                    HttpKind::Request { method, path, .. } => format!("{method} {path}"),
                    HttpKind::Response {
                        status_code,
                        reason,
                        ..
                    } => format!("HTTP {status_code} {reason}"),
                };
                if let Some(cred) = &message.auth_credential {
                    has_alert_signal = true;
                    app_infos.push(format!("{headline} [Auth: {}]", cred.preview));
                } else {
                    app_infos.push(headline);
                }
            }
            AppEvent::FtpCredential { command, .. } => {
                proto = "FTP".to_string();
                has_alert_signal = true;
                app_infos.push(format!("Cleartext {command}"));
            }
            AppEvent::TlsHandshake {
                audit,
                client_hello,
                server_hello,
                ..
            } => {
                proto = "TLS".to_string();
                pqc_status = Some(audit.status);
                if matches!(
                    audit.status,
                    PqcAuditStatus::PqcDowngrade | PqcAuditStatus::ObsoleteDraftPqc
                ) {
                    has_alert_signal = true;
                }
                let role = if server_hello.is_some() {
                    if audit.hrr_seen {
                        "HelloRetryRequest"
                    } else {
                        "ServerHello"
                    }
                } else if client_hello.is_some() {
                    "ClientHello"
                } else {
                    "Handshake"
                };
                let sni_part = audit
                    .sni
                    .as_deref()
                    .map(|s| format!(" SNI={s}"))
                    .unwrap_or_default();
                app_infos.push(format!("TLS {role}{sni_part} [{}]", audit.status));
            }
        }
    }

    let info = if !app_infos.is_empty() {
        app_infos.join(" | ")
    } else if let Some(TransportInfo::Tcp(t)) = &analysis.decoded.transport {
        let mut s = format!(
            "[{}] seq={} ack={} len={}",
            format_tcp_flags(t.flags),
            t.seq,
            t.ack_num,
            analysis.decoded.payload.len()
        );
        if analysis.tcp_health.retransmission {
            s.push_str(" [RETRANS]");
        } else if analysis.tcp_health.duplicate_ack {
            s.push_str(" [DUP-ACK]");
        } else if analysis.tcp_health.out_of_order {
            s.push_str(" [OOO]");
        }
        if let Some(rtt) = analysis.tcp_health.handshake_rtt_ns {
            s.push_str(&format!(" RTT={}", format_rtt(Some(rtt))));
        }
        s
    } else {
        analysis.decoded.summary()
    };

    let mut layers = Vec::new();
    layers.push(ProtocolLayerNode {
        title: format!(
            "Frame #{}: {} bytes on wire ({})",
            raw.index, raw.orig_len, raw.link_type
        ),
        byte_range: clamp_range(0, raw_cap),
        fields: vec![
            ("Index".to_string(), raw.index.to_string()),
            ("Timestamp".to_string(), time_display.clone()),
            ("Wire Len".to_string(), format!("{} B", raw.orig_len)),
            ("Link Type".to_string(), raw.link_type.to_string()),
        ],
    });

    if l2_end > 0 {
        let mut l2_fields = Vec::new();
        if let Some(sm) = analysis.decoded.src_mac {
            l2_fields.push(("Src MAC".to_string(), format_mac(sm)));
        }
        if let Some(dm) = analysis.decoded.dst_mac {
            l2_fields.push(("Dst MAC".to_string(), format_mac(dm)));
        }
        if !analysis.decoded.vlan_ids.is_empty() {
            let vids: Vec<String> = analysis
                .decoded
                .vlan_ids
                .iter()
                .map(|v| v.to_string())
                .collect();
            l2_fields.push(("VLAN IDs".to_string(), vids.join(", ")));
        }
        layers.push(ProtocolLayerNode {
            title: format!("Link Layer ({})", raw.link_type),
            byte_range: clamp_range(0, l2_end),
            fields: l2_fields,
        });
    }

    match &analysis.decoded.network {
        Some(NetworkInfo::Arp(arp)) => {
            let op_name = match arp.operation {
                1 => "Request (1)".to_string(),
                2 => "Reply (2)".to_string(),
                o => format!("Op({o})"),
            };
            layers.push(ProtocolLayerNode {
                title: format!("ARP {op_name}"),
                byte_range: clamp_range(l2_end, l3_end),
                fields: vec![
                    ("Sender MAC".to_string(), format_mac(arp.sender_mac)),
                    ("Sender IP".to_string(), arp.sender_ip.to_string()),
                    ("Target MAC".to_string(), format_mac(arp.target_mac)),
                    ("Target IP".to_string(), arp.target_ip.to_string()),
                ],
            });
        }
        Some(NetworkInfo::Ip {
            src_ip,
            dst_ip,
            version,
            ttl,
            proto,
        }) => {
            layers.push(ProtocolLayerNode {
                title: format!("Internet Protocol v{version} ({src_ip} -> {dst_ip})"),
                byte_range: clamp_range(l2_end, l3_end),
                fields: vec![
                    ("Source IP".to_string(), src_ip.to_string()),
                    ("Dest IP".to_string(), dst_ip.to_string()),
                    ("TTL / Hop".to_string(), ttl.to_string()),
                    ("Protocol".to_string(), format!("{proto:?}")),
                ],
            });
        }
        None => {}
    }

    match &analysis.decoded.transport {
        Some(TransportInfo::Tcp(t)) => {
            let mut tcp_fields = vec![
                ("Src Port".to_string(), t.src_port.to_string()),
                ("Dst Port".to_string(), t.dst_port.to_string()),
                ("Flags".to_string(), format_tcp_flags(t.flags)),
                (
                    "Seq / Ack".to_string(),
                    format!("{} / {}", t.seq, t.ack_num),
                ),
                ("Window".to_string(), t.window.to_string()),
            ];
            if let Some(rtt) = analysis.tcp_health.handshake_rtt_ns {
                tcp_fields.push(("Handshake RTT".to_string(), format_rtt(Some(rtt))));
            }
            if analysis.tcp_health.retransmission {
                tcp_fields.push(("Health".to_string(), "Retransmission".to_string()));
            } else if analysis.tcp_health.out_of_order {
                tcp_fields.push(("Health".to_string(), "Out-of-Order".to_string()));
            } else if analysis.tcp_health.duplicate_ack {
                tcp_fields.push(("Health".to_string(), "Duplicate ACK".to_string()));
            }
            layers.push(ProtocolLayerNode {
                title: format!(
                    "TCP ({} -> {}) [{}]",
                    t.src_port,
                    t.dst_port,
                    format_tcp_flags(t.flags)
                ),
                byte_range: clamp_range(l3_end, l4_end),
                fields: tcp_fields,
            });
        }
        Some(TransportInfo::Udp(u)) => {
            layers.push(ProtocolLayerNode {
                title: format!("UDP ({} -> {}) len={}", u.src_port, u.dst_port, u.length),
                byte_range: clamp_range(l3_end, l4_end),
                fields: vec![
                    ("Src Port".to_string(), u.src_port.to_string()),
                    ("Dst Port".to_string(), u.dst_port.to_string()),
                    ("Length".to_string(), u.length.to_string()),
                ],
            });
        }
        Some(TransportInfo::Icmp) => {
            layers.push(ProtocolLayerNode {
                title: "ICMP".to_string(),
                byte_range: clamp_range(l3_end, l4_end),
                fields: vec![(
                    "Payload Len".to_string(),
                    analysis.decoded.payload.len().to_string(),
                )],
            });
        }
        _ => {}
    }

    if !analysis.app_events.is_empty() || !analysis.decoded.payload.is_empty() {
        let mut l7_fields = Vec::new();
        let mut l7_title = format!("Payload ({} B)", analysis.decoded.payload.len());

        for ev in &analysis.app_events {
            match ev {
                AppEvent::Dns(dns) => {
                    l7_title = format!(
                        "DNS ({})",
                        if dns.is_response { "Response" } else { "Query" }
                    );
                    l7_fields.push(("Tx ID".to_string(), format!("{:#06x}", dns.id)));
                    l7_fields.push(("RCODE".to_string(), dns.rcode.to_string()));
                    for q in &dns.questions {
                        l7_fields.push((
                            "Question".to_string(),
                            format!("{} ({:?})", q.name, q.qtype),
                        ));
                    }
                    for ans in &dns.answers {
                        l7_fields.push((
                            "Answer".to_string(),
                            format!("{} -> {:?}", ans.name, ans.rdata),
                        ));
                    }
                }
                AppEvent::Http { message, .. } => {
                    l7_title = "HTTP/1.x".to_string();
                    match &message.kind {
                        HttpKind::Request {
                            method,
                            path,
                            version,
                        } => {
                            l7_fields.push((
                                "Request".to_string(),
                                format!("{method} {path} {version}"),
                            ));
                        }
                        HttpKind::Response {
                            version,
                            status_code,
                            reason,
                        } => {
                            l7_fields.push((
                                "Response".to_string(),
                                format!("{version} {status_code} {reason}"),
                            ));
                        }
                    }
                    if let Some(h) = &message.host {
                        l7_fields.push(("Host".to_string(), h.clone()));
                    }
                    if let Some(ua) = &message.user_agent {
                        l7_fields.push(("User-Agent".to_string(), ua.clone()));
                    }
                    if let Some(cred) = &message.auth_credential {
                        l7_fields.push(("Authorization".to_string(), cred.preview.clone()));
                    }
                }
                AppEvent::FtpCredential { command, .. } => {
                    l7_title = "FTP Cleartext".to_string();
                    l7_fields.push(("Command".to_string(), (*command).to_string()));
                }
                AppEvent::TlsHandshake {
                    audit,
                    client_hello,
                    server_hello,
                    ..
                } => {
                    l7_title = format!("TLS Handshake [{}]", audit.status);
                    if let Some(sni) = &audit.sni {
                        l7_fields.push(("SNI".to_string(), sni.clone()));
                    }
                    if let Some(ja4) = &audit.ja4 {
                        l7_fields.push(("JA4".to_string(), ja4.ja4.clone()));
                        l7_fields.push(("JA4 Raw".to_string(), ja4.ja4_raw.clone()));
                    }
                    l7_fields.push(("PQC Status".to_string(), audit.status.to_string()));
                    if let Some(g) = audit.negotiated_group {
                        l7_fields.push((
                            "Negotiated Group".to_string(),
                            format!("{} ({g:#06x})", named_group_name(g)),
                        ));
                    }
                    if audit.hrr_seen {
                        l7_fields
                            .push(("HRR".to_string(), "HelloRetryRequest observed".to_string()));
                    }
                    if let Some(ch) = client_hello {
                        let groups: Vec<String> = ch
                            .supported_groups
                            .iter()
                            .map(|&g| format!("{}({g:#06x})", named_group_name(g)))
                            .collect();
                        if !groups.is_empty() {
                            l7_fields.push(("Offered Groups".to_string(), groups.join(", ")));
                        }
                    }
                    if let Some(sh) = server_hello {
                        l7_fields.push(("Cipher".to_string(), format!("{:#06x}", sh.cipher_suite)));
                    }
                }
            }
        }
        if l7_fields.is_empty() {
            l7_fields.push((
                "Raw Payload".to_string(),
                format!("{} bytes", analysis.decoded.payload.len()),
            ));
        }

        layers.push(ProtocolLayerNode {
            title: l7_title,
            byte_range: clamp_range(l4_end, raw_cap),
            fields: l7_fields,
        });
    }

    PacketRowSnapshot {
        index: raw.index,
        timestamp_ns: raw.timestamp_ns,
        time_display,
        src,
        dst,
        proto,
        len: raw.orig_len,
        info,
        pqc_status,
        has_alert_signal,
        raw_bytes,
        layers,
        filter_target: PacketFilterTarget::from_analysis(analysis),
    }
}

static TERMINAL_PANIC_HOOK: Once = Once::new();

fn install_terminal_panic_hook() {
    TERMINAL_PANIC_HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let mut stdout = io::stdout();
            let _ = execute!(stdout, DisableMouseCapture, LeaveAlternateScreen, Show);
            let _ = disable_raw_mode();
            prev(info);
        }));
    });
}

pub(crate) struct TerminalGuard {
    raw_enabled: bool,
    alt_entered: bool,
    mouse_enabled: bool,
    restored: bool,
}

impl TerminalGuard {
    pub(crate) fn enter() -> io::Result<(Self, Terminal<CrosstermBackend<Stdout>>)> {
        install_terminal_panic_hook();
        enable_raw_mode()?;
        let mut guard = Self {
            raw_enabled: true,
            alt_entered: false,
            mouse_enabled: false,
            restored: false,
        };
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        guard.alt_entered = true;
        guard.mouse_enabled = true;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;
        terminal.clear()?;
        Ok((guard, terminal))
    }

    fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        let mut stdout = io::stdout();
        if self.mouse_enabled {
            let _ = execute!(stdout, DisableMouseCapture);
        }
        if self.alt_entered {
            let _ = execute!(stdout, LeaveAlternateScreen, Show);
        }
        if self.raw_enabled {
            let _ = disable_raw_mode();
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

pub fn run_tui_event_loop(
    ui_rx: Receiver<UiSnapshot>,
    initial_snapshot: UiSnapshot,
    initial_filter: Option<(String, DisplayFilter)>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let (_guard, mut terminal) = TerminalGuard::enter()?;
    let mut state = AppState::new(initial_snapshot, initial_filter);

    while !state.should_quit {
        while let Ok(snap) = ui_rx.try_recv() {
            state.apply_snapshot(snap);
        }

        terminal.draw(|frame| views::render(frame, &state))?;

        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                state.handle_key(key);
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    Ok(())
}
