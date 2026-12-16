pub mod picker;
pub mod views;
pub mod web;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Stdout, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use chrono::DateTime;
use crossbeam_channel::Receiver;
use crossterm::cursor::Show;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::Terminal;
use serde::Serialize;

use crate::capture::ring_buffer::RingBuffer;
use crate::capture::{LinkType, RawPacket};
use crate::config::{DisplayFilter, FilterInspectable, PacketFilterTarget};
use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::enrich::iana_service_name;
use crate::decode::http::HttpKind;
use crate::decode::pqc::{named_group_name, PqcAuditStatus};
use crate::decode::quic::QUIC_VERSION_2;
use crate::decode::tls::looks_like_tls_handshake_record;
use crate::decode::{ByteSpan, L4Proto, NetworkInfo, TransportInfo};
use crate::detect::beacon::BeaconEvaluation;
use crate::incident::slicer::EvidenceSlicer;
use crate::incident::storyboard::IncidentStoryboard;
use crate::incident::topology::{NetworkTopologySnapshot, TopologyEdge, TopologyNode, TrafficRole};
use crate::incident::{FlowTraceKey, StreamDirection, TrackedFlow, UiFlowTrace};
use crate::{PqcPostureSummary, TlsSessionSummary};

pub const MAX_UI_PACKETS: usize = 1_000;
pub const MAX_UI_RAW_BYTES: usize = 2_048;
pub const MAX_UI_ALERTS: usize = 500;
pub const MAX_UI_FLOWS: usize = 300;
pub const MAX_UI_TLS_SESSIONS: usize = 500;
pub const MAX_UI_BEACONS: usize = 300;
pub const PPS_HISTORY_LEN: usize = 60;
pub const STATUS_BANNER_TTL: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Packets = 0,
    Alerts = 1,
    Flows = 2,
    Pqc = 3,
    Beacons = 4,
    NetworkMap = 5,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Packets,
        Tab::Alerts,
        Tab::Flows,
        Tab::Pqc,
        Tab::Beacons,
        Tab::NetworkMap,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Packets => "1 Packets",
            Self::Alerts => "2 Alerts & Storyboards",
            Self::Flows => "3 Flows & Top Talkers",
            Self::Pqc => "4 PQC TLS Posture",
            Self::Beacons => "5 Beacon Monitor",
            Self::NetworkMap => "6 Network Map",
        }
    }

    pub fn short_title(self) -> &'static str {
        match self {
            Self::Packets => "1 Pkts",
            Self::Alerts => "2 Alerts",
            Self::Flows => "3 Flows",
            Self::Pqc => "4 PQC",
            Self::Beacons => "5 Beacons",
            Self::NetworkMap => "6 NetMap",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Packets => Self::Alerts,
            Self::Alerts => Self::Flows,
            Self::Flows => Self::Pqc,
            Self::Pqc => Self::Beacons,
            Self::Beacons => Self::NetworkMap,
            Self::NetworkMap => Self::Packets,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Packets => Self::NetworkMap,
            Self::Alerts => Self::Packets,
            Self::Flows => Self::Alerts,
            Self::Pqc => Self::Flows,
            Self::Beacons => Self::Pqc,
            Self::NetworkMap => Self::Beacons,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkLayoutMode {
    SrcDstSplit,
    RadialHub,
}

impl NetworkLayoutMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::SrcDstSplit => Self::RadialHub,
            Self::RadialHub => Self::SrcDstSplit,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SrcDstSplit => "Src->Dst Split",
            Self::RadialHub => "Radial Hub",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkRoleFilter {
    All,
    SourcesOnly,
    DestinationsOnly,
}

impl NetworkRoleFilter {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::SourcesOnly,
            Self::SourcesOnly => Self::DestinationsOnly,
            Self::DestinationsOnly => Self::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::SourcesOnly => "Sources Only",
            Self::DestinationsOnly => "Destinations Only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPaneFocus {
    Nodes,
    Interactions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorScope {
    PerFlow,
    FullScope,
}

impl InspectorScope {
    pub fn toggle(self) -> Self {
        match self {
            Self::PerFlow => Self::FullScope,
            Self::FullScope => Self::PerFlow,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::PerFlow => "Per-Flow",
            Self::FullScope => "Full-Scope",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorTab {
    Tree = 0,
    Graph = 1,
    Travel = 2,
    Stream = 3,
}

impl InspectorTab {
    pub const ALL: [InspectorTab; 4] = [
        InspectorTab::Tree,
        InspectorTab::Graph,
        InspectorTab::Travel,
        InspectorTab::Stream,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Tree => "[1] Packet Tree",
            Self::Graph => "[2] Flow Graph",
            Self::Travel => "[3] Packet Travel",
            Self::Stream => "[4] Follow Stream",
        }
    }

    pub fn short_title(self) -> &'static str {
        match self {
            Self::Tree => "1 Tree",
            Self::Graph => "2 Graph",
            Self::Travel => "3 Travel",
            Self::Stream => "4 Stream",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Tree => Self::Graph,
            Self::Graph => Self::Travel,
            Self::Travel => Self::Stream,
            Self::Stream => Self::Tree,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Tree => Self::Stream,
            Self::Graph => Self::Tree,
            Self::Travel => Self::Graph,
            Self::Stream => Self::Travel,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiMode {
    InterfacePicker,
    Dashboard,
    Inspector(InspectorTab),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDisplayMode {
    Utf8,
    Ascii,
    Hex,
}

impl StreamDisplayMode {
    pub fn next(self) -> Self {
        match self {
            Self::Utf8 => Self::Ascii,
            Self::Ascii => Self::Hex,
            Self::Hex => Self::Utf8,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8",
            Self::Ascii => "ASCII",
            Self::Hex => "HEX",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeCursorItem {
    Layer(usize),
    Field(usize, usize),
    SubField(usize, usize, usize),
}

#[derive(Debug, Clone, Default)]
pub struct UiHitboxes {
    pub dashboard_tabs: Vec<(Tab, Rect)>,
    pub dashboard_body: Rect,
    pub dashboard_scroll_offset: usize,
    pub dashboard_card_height: u16,
    pub netmap_left_pane: Rect,
    pub netmap_right_pane: Rect,
    pub netmap_interaction_body: Rect,
    pub netmap_interaction_offset: usize,
    pub inspector_tabs: Vec<(InspectorTab, Rect)>,
    pub inspector_tree_body: Rect,
    pub inspector_tree_offset: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolFieldNode {
    pub name: String,
    pub value: String,
    pub span: Option<ByteSpan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ProtocolFieldNode>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolLayerNode {
    pub title: String,
    pub span: Option<ByteSpan>,
    pub fields: Vec<ProtocolFieldNode>,
}

#[derive(Debug, Clone, Serialize)]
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
    pub link_type: LinkType,
    pub interface: Option<String>,
    pub flow_trace_key: Option<FlowTraceKey>,
    #[serde(skip_serializing)]
    pub raw_bytes: Vec<u8>,
    pub layers: Vec<ProtocolLayerNode>,
    pub filter_target: PacketFilterTarget,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiTlsSession {
    pub summary: TlsSessionSummary,
    pub tls_version: Option<String>,
    pub ja4_raw: Option<String>,
    pub offered_groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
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

#[derive(Debug, Clone, Default, Serialize)]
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
    pub flow_traces: Vec<UiFlowTrace>,
    pub topology: NetworkTopologySnapshot,
    pub web_url: Option<String>,
}

pub struct AppState {
    pub mode: UiMode,
    pub active_tab: Tab,
    pub snapshot: UiSnapshot,
    pub paused: bool,
    pub should_quit: bool,

    pub selected_packet: usize,
    pub selected_layer: usize,
    pub tree_cursor: usize,
    pub expanded_layers: HashSet<usize>,
    pub expanded_fields: HashSet<(usize, usize)>,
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

    pub netmap_layout: NetworkLayoutMode,
    pub netmap_filter: NetworkRoleFilter,
    pub netmap_focus: NetworkPaneFocus,
    pub selected_netmap_node: usize,
    pub selected_netmap_node_id: Option<String>,
    pub selected_netmap_interaction: usize,

    pub inspector_scope: InspectorScope,
    pub inspector_dot_visual: bool,
    pub inspector_flow_override: Option<FlowTraceKey>,

    pub filter_editing: bool,
    pub filter_input: String,
    pub filter_error: Option<String>,
    pub active_filter_expr: Option<String>,
    pub active_filter: Option<DisplayFilter>,

    pub dot_scroll: usize,
    pub travel_scroll: usize,
    pub stream_scroll: usize,
    pub stream_mode: StreamDisplayMode,
    pub stream_search_editing: bool,
    pub stream_search_input: String,
    pub stream_search_query: Option<String>,
    pub stream_match_index: usize,

    pub evidence_dir: PathBuf,
    pub enable_active_probes: bool,
    pub next_export_id: u64,
    pub status_message: Option<String>,
    pub status_set_at: Option<Instant>,
    pub async_status: Arc<Mutex<Option<String>>>,
    pub shared_ring: Option<Arc<Mutex<RingBuffer>>>,
    pub active_probe_cache: Arc<Mutex<HashMap<IpAddr, Vec<String>>>>,
    pub last_copied_dot: Option<String>,
    pub hitboxes: UiHitboxes,
    last_click: Option<(Tab, usize, Instant)>,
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
            mode: UiMode::Dashboard,
            active_tab: Tab::Packets,
            snapshot: initial_snapshot,
            paused: false,
            should_quit: false,
            selected_packet: 0,
            selected_layer: 0,
            tree_cursor: 0,
            expanded_layers,
            expanded_fields: HashSet::new(),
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
            netmap_layout: NetworkLayoutMode::SrcDstSplit,
            netmap_filter: NetworkRoleFilter::All,
            netmap_focus: NetworkPaneFocus::Nodes,
            selected_netmap_node: 0,
            selected_netmap_node_id: None,
            selected_netmap_interaction: 0,
            inspector_scope: InspectorScope::PerFlow,
            inspector_dot_visual: true,
            inspector_flow_override: None,
            filter_editing: false,
            filter_input,
            filter_error: None,
            active_filter_expr,
            active_filter,
            dot_scroll: 0,
            travel_scroll: 0,
            stream_scroll: 0,
            stream_mode: StreamDisplayMode::Utf8,
            stream_search_editing: false,
            stream_search_input: String::new(),
            stream_search_query: None,
            stream_match_index: 0,
            evidence_dir: PathBuf::from("./evidence"),
            enable_active_probes: false,
            next_export_id: 1,
            status_message: None,
            status_set_at: None,
            async_status: Arc::new(Mutex::new(None)),
            shared_ring: None,
            active_probe_cache: Arc::new(Mutex::new(HashMap::new())),
            last_copied_dot: None,
            hitboxes: UiHitboxes::default(),
            last_click: None,
        }
    }

    pub fn with_runtime_context(
        mut self,
        evidence_dir: PathBuf,
        enable_active_probes: bool,
        shared_ring: Option<Arc<Mutex<RingBuffer>>>,
    ) -> Self {
        self.evidence_dir = evidence_dir;
        self.enable_active_probes = enable_active_probes;
        self.shared_ring = shared_ring;
        self
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        self.status_message = Some(msg.into());
        self.status_set_at = Some(Instant::now());
    }

    pub fn clear_status(&mut self) {
        self.status_message = None;
        self.status_set_at = None;
    }

    pub fn poll_async_status(&mut self) {
        let next_msg = self.async_status.try_lock().ok().and_then(|mut g| g.take());
        if let Some(msg) = next_msg {
            self.set_status(msg);
            return;
        }
        if self.status_message.is_some() {
            match self.status_set_at {
                None => self.status_set_at = Some(Instant::now()),
                Some(ts) if ts.elapsed() >= STATUS_BANNER_TTL => self.clear_status(),
                Some(_) => {}
            }
        }
    }

    pub fn is_text_input_focused(&self) -> bool {
        self.filter_editing || self.stream_search_editing
    }

    pub fn apply_snapshot(&mut self, incoming: UiSnapshot) {
        if self.paused {
            self.snapshot.capture_finished = incoming.capture_finished;
            self.snapshot.captured_packets = incoming.captured_packets;
            self.snapshot.decoded_packets = incoming.decoded_packets;
            self.snapshot.decode_errors = incoming.decode_errors;
            self.snapshot.dropped_packets = incoming.dropped_packets;
            self.snapshot.total_flows = incoming.total_flows;
            self.snapshot.active_alerts = incoming.active_alerts;
            self.snapshot.pps_history = incoming.pps_history;
            self.snapshot.current_pps = incoming.current_pps;
            self.snapshot.web_url = incoming.web_url;
            return;
        }
        let follow_tail = self.snapshot.is_live
            && !self.snapshot.capture_finished
            && self.mode == UiMode::Dashboard
            && self.selected_packet.saturating_add(1) >= self.filtered_packet_indices().len();

        self.snapshot = incoming;
        if follow_tail {
            let count = self.filtered_packet_indices().len();
            self.selected_packet = count.saturating_sub(1);
        }
        if let Some(target_id) = self.selected_netmap_node_id.clone() {
            let nodes = self.filtered_netmap_nodes();
            if let Some(pos) = nodes.iter().position(|n| n.id == target_id) {
                self.selected_netmap_node = pos;
            }
        }
        self.clamp_selections();
    }

    pub fn filtered_netmap_nodes(&self) -> Vec<&TopologyNode> {
        self.snapshot
            .topology
            .nodes
            .iter()
            .filter(|n| match self.netmap_filter {
                NetworkRoleFilter::All => true,
                NetworkRoleFilter::SourcesOnly => {
                    matches!(n.role, TrafficRole::Source | TrafficRole::Both)
                }
                NetworkRoleFilter::DestinationsOnly => {
                    matches!(n.role, TrafficRole::Destination | TrafficRole::Both)
                }
            })
            .collect()
    }

    pub fn selected_netmap_node_item(&self) -> Option<&TopologyNode> {
        let nodes = self.filtered_netmap_nodes();
        nodes
            .get(self.selected_netmap_node)
            .or_else(|| nodes.first())
            .copied()
    }

    pub fn netmap_interactions_for_node<'a>(
        &'a self,
        node: &TopologyNode,
    ) -> Vec<(&'a TopologyEdge, bool)> {
        match node.role {
            TrafficRole::Source | TrafficRole::Both => self
                .snapshot
                .topology
                .edges
                .iter()
                .filter(|e| e.src_id == node.id)
                .map(|e| (e, true))
                .collect(),
            TrafficRole::Destination => self
                .snapshot
                .topology
                .edges
                .iter()
                .filter(|e| e.dst_id == node.id)
                .map(|e| (e, false))
                .collect(),
            TrafficRole::Gateway => self
                .snapshot
                .topology
                .edges
                .iter()
                .filter(|e| e.src_id == node.id || e.dst_id == node.id)
                .map(|e| (e, e.src_id == node.id))
                .collect(),
        }
    }

    fn sync_netmap_node_id(&mut self) {
        self.selected_netmap_node_id = self
            .filtered_netmap_nodes()
            .get(self.selected_netmap_node)
            .map(|n| n.id.clone());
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

    pub fn selected_packet_row(&self) -> Option<&PacketRowSnapshot> {
        let filtered = self.filtered_packet_indices();
        let pkt = filtered
            .get(self.selected_packet)
            .and_then(|&idx| self.snapshot.packets.get(idx));
        if pkt.is_some() && self.active_tab == Tab::Packets {
            return pkt;
        }
        if let Some(flow) = self.inspected_flow() {
            if let Some(found) = self.snapshot.packets.iter().find(|p| {
                p.filter_target.has_ip(flow.client_ip)
                    && p.filter_target.has_ip(flow.server_ip)
                    && (flow.server_port == 0 || p.filter_target.has_port(flow.server_port))
            }) {
                return Some(found);
            }
        }
        pkt
    }

    pub fn inspected_alert(&self) -> Option<&IncidentStoryboard> {
        match self.active_tab {
            Tab::Alerts => self.snapshot.alerts.get(self.selected_alert),
            _ => {
                let flow = self.inspected_flow()?;
                self.snapshot.alerts.iter().find(|a| {
                    (a.src_ip == flow.client_ip && a.dst_ip == flow.server_ip)
                        || (a.src_ip == flow.server_ip && a.dst_ip == flow.client_ip)
                })
            }
        }
    }

    pub fn inspected_flow(&self) -> Option<&TrackedFlow> {
        if let Some(ftk) = &self.inspector_flow_override {
            if let Some(f) = self.snapshot.flows.iter().find(|f| {
                f.client_ip == ftk.client_ip
                    && f.client_port == ftk.client_port
                    && f.server_ip == ftk.server_ip
                    && f.server_port == ftk.server_port
                    && f.proto == ftk.proto
            }) {
                return Some(f);
            }
        }
        match self.active_tab {
            Tab::Flows => {
                let sorted = self.sorted_flow_indices();
                sorted
                    .get(self.selected_flow)
                    .and_then(|&idx| self.snapshot.flows.get(idx))
            }
            Tab::Packets => {
                let pkt = self
                    .filtered_packet_indices()
                    .get(self.selected_packet)
                    .and_then(|&idx| self.snapshot.packets.get(idx))?;
                if let Some(ftk) = &pkt.flow_trace_key {
                    if let Some(f) = self.snapshot.flows.iter().find(|f| {
                        f.client_ip == ftk.client_ip
                            && f.client_port == ftk.client_port
                            && f.server_ip == ftk.server_ip
                            && f.server_port == ftk.server_port
                            && f.proto == ftk.proto
                    }) {
                        return Some(f);
                    }
                }
                let src = pkt.filter_target.src_ip?;
                let dst = pkt.filter_target.dst_ip?;
                self.snapshot.flows.iter().find(|f| {
                    (f.client_ip == src && f.server_ip == dst)
                        || (f.client_ip == dst && f.server_ip == src)
                })
            }
            Tab::Alerts => {
                let sb = self.snapshot.alerts.get(self.selected_alert)?;
                self.snapshot.flows.iter().find(|f| {
                    (f.client_ip == sb.src_ip
                        && f.server_ip == sb.dst_ip
                        && (sb.dst_port == 0 || f.server_port == sb.dst_port))
                        || (f.server_ip == sb.src_ip && f.client_ip == sb.dst_ip)
                })
            }
            Tab::Pqc => {
                let grouped = group_pqc_sessions(&self.snapshot.tls_sessions);
                let row = grouped.get(self.selected_pqc)?;
                let sum = &row.sample.summary;
                self.snapshot.flows.iter().find(|f| {
                    f.client_ip == sum.src_ip
                        && f.server_ip == sum.dst_ip
                        && f.server_port == sum.dst_port
                })
            }
            Tab::Beacons => {
                let b = self.snapshot.beacons.get(self.selected_beacon)?;
                let tup = b.eval.tuple;
                self.snapshot.flows.iter().find(|f| {
                    f.client_ip == tup.src_ip
                        && f.server_ip == tup.dst_ip
                        && f.server_port == tup.dst_port
                })
            }
            Tab::NetworkMap => {
                let node = self.selected_netmap_node_item()?;
                let interactions = self.netmap_interactions_for_node(node);
                let (edge, _) = interactions.get(self.selected_netmap_interaction)?;
                self.find_matching_flow_for_edge(edge)
            }
        }
    }

    fn find_matching_flow_for_edge(&self, edge: &TopologyEdge) -> Option<&TrackedFlow> {
        let src_ip: IpAddr = edge.src_id.parse().ok()?;
        let dst_ip: IpAddr = edge.dst_id.parse().ok()?;
        let sorted = self.sorted_flow_indices();
        let matches_pair = |f: &&TrackedFlow| {
            (f.client_ip == src_ip && f.server_ip == dst_ip)
                || (f.client_ip == dst_ip && f.server_ip == src_ip)
        };
        if let Some(&port) = edge.top_ports.first() {
            if let Some(exact) = sorted
                .iter()
                .filter_map(|&idx| self.snapshot.flows.get(idx))
                .find(|f| matches_pair(f) && (f.server_port == port || f.client_port == port))
            {
                return Some(exact);
            }
        }
        sorted
            .iter()
            .filter_map(|&idx| self.snapshot.flows.get(idx))
            .find(matches_pair)
    }

    pub fn inspected_flow_trace(&self) -> Option<&UiFlowTrace> {
        if let Some(flow) = self.inspected_flow() {
            if let Some(t) = self.snapshot.flow_traces.iter().find(|t| {
                t.key.client_ip == flow.client_ip
                    && t.key.client_port == flow.client_port
                    && t.key.server_ip == flow.server_ip
                    && t.key.server_port == flow.server_port
                    && t.key.proto == flow.proto
            }) {
                return Some(t);
            }
        }
        if let Some(pkt) = self
            .filtered_packet_indices()
            .get(self.selected_packet)
            .and_then(|&idx| self.snapshot.packets.get(idx))
        {
            if let Some(ftk) = &pkt.flow_trace_key {
                return self.snapshot.flow_traces.iter().find(|t| &t.key == ftk);
            }
        }
        None
    }

    pub fn inspected_dot(&self) -> String {
        if self.active_tab == Tab::Alerts {
            if let Some(sb) = self.inspected_alert() {
                return sb.to_dot();
            }
        }
        if let Some(flow) = self.inspected_flow() {
            return flow.to_dot();
        }
        if let Some(sb) = self.inspected_alert() {
            return sb.to_dot();
        }
        "digraph pktwatch_empty {\n  empty [label=\"No flow or incident selected\"];\n}\n"
            .to_string()
    }

    pub fn visible_tree_items(&self, pkt: &PacketRowSnapshot) -> Vec<TreeCursorItem> {
        let mut items = Vec::new();
        for (l_idx, layer) in pkt.layers.iter().enumerate() {
            items.push(TreeCursorItem::Layer(l_idx));
            if self.expanded_layers.contains(&l_idx) {
                for (f_idx, field) in layer.fields.iter().enumerate() {
                    items.push(TreeCursorItem::Field(l_idx, f_idx));
                    if !field.children.is_empty() && self.expanded_fields.contains(&(l_idx, f_idx))
                    {
                        for sf_idx in 0..field.children.len() {
                            items.push(TreeCursorItem::SubField(l_idx, f_idx, sf_idx));
                        }
                    }
                }
            }
        }
        items
    }

    pub fn active_tree_span(&self, pkt: &PacketRowSnapshot) -> Option<ByteSpan> {
        let items = self.visible_tree_items(pkt);
        match items.get(self.tree_cursor) {
            Some(TreeCursorItem::Layer(l)) => pkt.layers.get(*l).and_then(|node| node.span),
            Some(TreeCursorItem::Field(l, f)) => pkt
                .layers
                .get(*l)
                .and_then(|node| node.fields.get(*f))
                .and_then(|field| field.span),
            Some(TreeCursorItem::SubField(l, f, sf)) => pkt
                .layers
                .get(*l)
                .and_then(|node| node.fields.get(*f))
                .and_then(|field| field.children.get(*sf))
                .and_then(|child| child.span),
            None => pkt
                .layers
                .get(self.selected_layer)
                .and_then(|node| node.span),
        }
    }

    pub fn clamp_selections(&mut self) {
        let pkt_len = self.filtered_packet_indices().len();
        if pkt_len == 0 {
            self.selected_packet = 0;
            self.selected_layer = 0;
            self.tree_cursor = 0;
        } else {
            self.selected_packet = self.selected_packet.min(pkt_len.saturating_sub(1));
            if let Some(&real_idx) = self.filtered_packet_indices().get(self.selected_packet) {
                if let Some(pkt) = self.snapshot.packets.get(real_idx) {
                    if pkt.layers.is_empty() {
                        self.selected_layer = 0;
                        self.tree_cursor = 0;
                    } else {
                        self.selected_layer =
                            self.selected_layer.min(pkt.layers.len().saturating_sub(1));
                        let vis_len = self.visible_tree_items(pkt).len();
                        self.tree_cursor = self.tree_cursor.min(vis_len.saturating_sub(1));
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

        let net_len = self.filtered_netmap_nodes().len();
        if net_len == 0 {
            self.selected_netmap_node = 0;
            self.selected_netmap_node_id = None;
            self.selected_netmap_interaction = 0;
        } else {
            self.selected_netmap_node = self.selected_netmap_node.min(net_len.saturating_sub(1));
            let node_opt = self
                .filtered_netmap_nodes()
                .get(self.selected_netmap_node)
                .copied()
                .cloned();
            let int_len = node_opt
                .as_ref()
                .map(|n| self.netmap_interactions_for_node(n).len())
                .unwrap_or(0);
            if int_len == 0 {
                self.selected_netmap_interaction = 0;
            } else {
                self.selected_netmap_interaction = self
                    .selected_netmap_interaction
                    .min(int_len.saturating_sub(1));
            }
            self.selected_netmap_node_id = node_opt.map(|n| n.id);
        }
    }

    fn current_list_len(&self) -> usize {
        match self.active_tab {
            Tab::Packets => self.filtered_packet_indices().len(),
            Tab::Alerts => self.snapshot.alerts.len(),
            Tab::Flows => self.snapshot.flows.len(),
            Tab::Pqc => group_pqc_sessions(&self.snapshot.tls_sessions).len(),
            Tab::Beacons => self.snapshot.beacons.len(),
            Tab::NetworkMap => match self.netmap_focus {
                NetworkPaneFocus::Nodes => self.filtered_netmap_nodes().len(),
                NetworkPaneFocus::Interactions => self
                    .selected_netmap_node_item()
                    .map(|n| self.netmap_interactions_for_node(n).len())
                    .unwrap_or(0),
            },
        }
    }

    fn current_selection_mut(&mut self) -> &mut usize {
        match self.active_tab {
            Tab::Packets => &mut self.selected_packet,
            Tab::Alerts => &mut self.selected_alert,
            Tab::Flows => &mut self.selected_flow,
            Tab::Pqc => &mut self.selected_pqc,
            Tab::Beacons => &mut self.selected_beacon,
            Tab::NetworkMap => match self.netmap_focus {
                NetworkPaneFocus::Nodes => &mut self.selected_netmap_node,
                NetworkPaneFocus::Interactions => &mut self.selected_netmap_interaction,
            },
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.current_list_len();
        if len == 0 {
            *self.current_selection_mut() = 0;
            return;
        }
        let max_idx = len.saturating_sub(1);
        let prev_node = self.selected_netmap_node;
        let sel = self.current_selection_mut();
        if delta < 0 {
            *sel = sel.saturating_sub(delta.unsigned_abs());
        } else {
            *sel = sel.saturating_add(delta as usize).min(max_idx);
        }
        if self.active_tab == Tab::Packets {
            self.clamp_selections();
        } else if self.active_tab == Tab::NetworkMap
            && self.netmap_focus == NetworkPaneFocus::Nodes
            && self.selected_netmap_node != prev_node
        {
            self.selected_netmap_interaction = 0;
            self.sync_netmap_node_id();
            self.clamp_selections();
        }
    }

    pub fn apply_quick_filter(&mut self) {
        let expr = match self.active_tab {
            Tab::Packets => {
                let Some(&idx) = self.filtered_packet_indices().get(self.selected_packet) else {
                    return;
                };
                let Some(pkt) = self.snapshot.packets.get(idx) else {
                    return;
                };
                let Some(ip) = pkt
                    .filter_target
                    .src_ip
                    .or_else(|| pkt.filter_target.arp_sender_ip.map(IpAddr::V4))
                else {
                    return; // No-op on non-IP rows
                };
                if let Some(port) = pkt.filter_target.dst_port.filter(|&p| p > 0) {
                    format!("ip=={ip} and port=={port}")
                } else {
                    format!("ip=={ip}")
                }
            }
            Tab::Alerts => {
                let Some(a) = self.snapshot.alerts.get(self.selected_alert) else {
                    return;
                };
                if a.dst_port > 0 {
                    format!("ip=={} and port=={}", a.src_ip, a.dst_port)
                } else {
                    format!("ip=={}", a.src_ip)
                }
            }
            Tab::Flows => {
                let sorted = self.sorted_flow_indices();
                let Some(&idx) = sorted.get(self.selected_flow) else {
                    return;
                };
                let Some(f) = self.snapshot.flows.get(idx) else {
                    return;
                };
                if f.server_port > 0 {
                    format!("ip=={} and port=={}", f.client_ip, f.server_port)
                } else {
                    format!("ip=={}", f.client_ip)
                }
            }
            Tab::Pqc => {
                let grouped = group_pqc_sessions(&self.snapshot.tls_sessions);
                let Some(row) = grouped.get(self.selected_pqc) else {
                    return;
                };
                format!(
                    "ip=={} and port=={}",
                    row.sample.summary.dst_ip, row.sample.summary.dst_port
                )
            }
            Tab::Beacons => {
                let Some(b) = self.snapshot.beacons.get(self.selected_beacon) else {
                    return;
                };
                format!(
                    "ip=={} and port=={}",
                    b.eval.tuple.src_ip, b.eval.tuple.dst_port
                )
            }
            Tab::NetworkMap => {
                let Some(node) = self.selected_netmap_node_item() else {
                    return;
                };
                let interactions = self.netmap_interactions_for_node(node);
                if let Some((edge, _)) = interactions.get(self.selected_netmap_interaction) {
                    format!("ip=={} and ip=={}", edge.src_id, edge.dst_id)
                } else {
                    format!("ip=={}", node.id)
                }
            }
        };

        if let Ok(df) = DisplayFilter::parse(&expr) {
            self.active_filter = Some(df);
            self.active_filter_expr = Some(expr.clone());
            self.filter_input = expr.clone();
            self.filter_error = None;
            self.selected_packet = 0;
            self.clamp_selections();
            self.set_status(format!("Quick filter: {expr}"));
        }
    }

    pub fn trigger_export(&mut self) {
        let (target_src, target_dst, label) = match self.inspected_flow() {
            Some(f) => (
                Some(f.client_ip),
                Some(f.server_ip),
                format!("flow_{}_{}", f.client_ip, f.server_port),
            ),
            None => match self.inspected_alert() {
                Some(a) => (Some(a.src_ip), Some(a.dst_ip), a.rule_id.clone()),
                None => match self
                    .filtered_packet_indices()
                    .get(self.selected_packet)
                    .and_then(|&i| self.snapshot.packets.get(i))
                {
                    Some(p) => (
                        p.filter_target
                            .src_ip
                            .or_else(|| p.filter_target.arp_sender_ip.map(IpAddr::V4)),
                        p.filter_target
                            .dst_ip
                            .or_else(|| p.filter_target.arp_target_ip.map(IpAddr::V4)),
                        format!("pkt_{}", p.index),
                    ),
                    None => (None, None, "capture".to_string()),
                },
            },
        };

        let mut packets: Vec<RawPacket> = if let Some(ring) = &self.shared_ring {
            if let Ok(guard) = ring.try_lock() {
                guard.snapshot_window(i64::MIN, i64::MAX, |raw| {
                    let Some(s) = target_src else {
                        return true;
                    };
                    if let Ok(dec) = crate::decode::dissect_packet(raw) {
                        match (&dec.network, target_dst) {
                            (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(d)) => {
                                (*src_ip == s && *dst_ip == d) || (*src_ip == d && *dst_ip == s)
                            }
                            (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), None) => {
                                *src_ip == s || *dst_ip == s
                            }
                            (Some(NetworkInfo::Arp(arp)), _) => {
                                IpAddr::V4(arp.sender_ip) == s || IpAddr::V4(arp.target_ip) == s
                            }
                            _ => false,
                        }
                    } else {
                        false
                    }
                })
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        if packets.is_empty() {
            packets = self
                .snapshot
                .packets
                .iter()
                .filter(|p| {
                    let Some(s) = target_src else {
                        return true;
                    };
                    match target_dst {
                        Some(d) => p.filter_target.has_ip(s) && p.filter_target.has_ip(d),
                        None => p.filter_target.has_ip(s),
                    }
                })
                .map(|p| RawPacket {
                    index: p.index,
                    timestamp_ns: p.timestamp_ns,
                    link_type: p.link_type,
                    orig_len: p.len,
                    data: p.raw_bytes.clone(),
                    interface: p.interface.clone(),
                })
                .collect();
        }

        if packets.is_empty() {
            self.set_status("No packets matched selection for export");
            return;
        }

        let export_id = self.next_export_id;
        self.next_export_id = self.next_export_id.saturating_add(1);
        let evidence_dir = self.evidence_dir.clone();
        let status_slot = Arc::clone(&self.async_status);

        self.set_status(format!("Exporting {} packets...", packets.len()));
        let _ = std::thread::Builder::new()
            .name("pktwatch-export".to_string())
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let msg = match EvidenceSlicer::export_packets_slice(
                    &evidence_dir,
                    export_id,
                    &label,
                    &packets,
                ) {
                    Some(done) => format!(
                        "Exported {} pkts -> {}",
                        done.packet_count,
                        done.path.display()
                    ),
                    None => "Export failed (unable to write evidence file)".to_string(),
                };
                if let Ok(mut guard) = status_slot.lock() {
                    *guard = Some(msg);
                }
            });
    }

    fn export_file_id(&self) -> String {
        if let Some(flow) = self.inspected_flow() {
            FlowTraceKey::from_tracked(flow).safe_file_id()
        } else if let Some(sb) = self.inspected_alert() {
            format!("alert_{}", sb.alert_id)
        } else if let Some(pkt) = self.selected_packet_row() {
            format!("pkt_{}", pkt.index)
        } else {
            "session".to_string()
        }
    }

    pub fn is_full_scope_graph(&self) -> bool {
        (self.mode == UiMode::Dashboard && self.active_tab == Tab::NetworkMap)
            || (matches!(self.mode, UiMode::Inspector(_))
                && self.inspector_scope == InspectorScope::FullScope)
    }

    pub fn active_inspector_dot(&self) -> String {
        if self.is_full_scope_graph() {
            self.snapshot.topology.to_dot()
        } else {
            self.inspected_dot()
        }
    }

    fn export_dot_filename_stem(&self) -> String {
        if self.is_full_scope_graph() {
            "network_full".to_string()
        } else {
            format!("flow_{}", self.export_file_id())
        }
    }

    fn copy_dot_to_clipboard(&mut self) {
        let dot = self.active_inspector_dot();
        self.last_copied_dot = Some(dot.clone());

        // Emit OSC 52 sequence when writing to a real terminal (avoid polluting test output)
        #[cfg(not(test))]
        {
            let b64 = base64_encode(dot.as_bytes());
            let mut stdout = io::stdout();
            let _ = write!(stdout, "\x1b]52;c;{b64}\x07");
            let _ = stdout.flush();
            let _ = try_system_clipboard(&dot);
        }

        self.set_status("Copied DOT graph (OSC 52 / clipboard)");
    }

    fn save_dot_file(&mut self) -> Option<PathBuf> {
        let dot = self.active_inspector_dot();
        if fs::create_dir_all(&self.evidence_dir).is_err() {
            self.set_status("Failed to create evidence dir for DOT");
            return None;
        }
        let stem = self.export_dot_filename_stem();
        let path = self.evidence_dir.join(format!("{stem}.dot"));
        match fs::write(&path, dot) {
            Ok(()) => {
                self.set_status(format!("Saved DOT -> {}", path.display()));
                Some(path)
            }
            Err(err) => {
                self.set_status(format!("Save DOT error: {err}"));
                None
            }
        }
    }

    fn run_graphviz_svg(cmd_name: &str, dot: &str) -> Result<Vec<u8>, String> {
        let mut child = Command::new(cmd_name)
            .arg("-Tsvg")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("`{cmd_name}` unavailable: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(dot.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("{cmd_name} execution error: {e}"))?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            let err_txt = String::from_utf8_lossy(&out.stderr);
            Err(format!("{cmd_name} -Tsvg failed: {}", err_txt.trim()))
        }
    }

    fn render_dot_svg(&mut self) {
        let dot = self.active_inspector_dot();
        if fs::create_dir_all(&self.evidence_dir).is_err() {
            self.set_status("Failed to create evidence dir for SVG");
            return;
        }
        let stem = self.export_dot_filename_stem();
        let svg_path = self.evidence_dir.join(format!("{stem}.svg"));
        let prefer_twopi =
            self.is_full_scope_graph() && self.netmap_layout == NetworkLayoutMode::RadialHub;

        let render_res = if prefer_twopi {
            Self::run_graphviz_svg("twopi", &dot).or_else(|_| Self::run_graphviz_svg("dot", &dot))
        } else {
            Self::run_graphviz_svg("dot", &dot)
        };

        match render_res {
            Ok(svg_bytes) => match fs::write(&svg_path, &svg_bytes) {
                Ok(()) => {
                    self.set_status(format!("Rendered SVG -> {}", svg_path.display()));
                }
                Err(err) => {
                    self.set_status(format!("Write SVG error: {err}"));
                }
            },
            Err(err_msg) => {
                self.set_status(format!("{err_msg}; save `.dot` with [s] instead"));
            }
        }
    }

    fn save_follow_stream_file(&mut self) {
        let Some(trace) = self.inspected_flow_trace().cloned() else {
            self.set_status("No stream transcript for selected flow");
            return;
        };
        if fs::create_dir_all(&self.evidence_dir).is_err() {
            self.set_status("Failed to create evidence dir");
            return;
        }
        let id = self.export_file_id();
        let path = self.evidence_dir.join(format!("stream_{id}.txt"));
        let mut out = String::new();
        for chunk in &trace.transcript.chunks {
            let tag = match chunk.direction {
                StreamDirection::ClientToServer => ">>> C2S",
                StreamDirection::ServerToClient => "<<< S2C",
            };
            out.push_str(&format!("[{tag} {}B]\n", chunk.data.len()));
            out.push_str(&String::from_utf8_lossy(&chunk.data));
            out.push('\n');
        }
        match fs::write(&path, out) {
            Ok(()) => {
                self.set_status(format!("Saved stream -> {}", path.display()));
            }
            Err(err) => {
                self.set_status(format!("Save stream error: {err}"));
            }
        }
    }

    pub fn maybe_spawn_active_probe(&self) {
        if self.snapshot.is_live && self.enable_active_probes {
            #[cfg(not(test))]
            {
                let Some(ip) = self.inspected_flow().map(|f| f.server_ip) else {
                    return;
                };
                if let Ok(cache) = self.active_probe_cache.lock() {
                    if cache.contains_key(&ip) {
                        return;
                    }
                }
                let cache_arc = Arc::clone(&self.active_probe_cache);
                if let Ok(mut cache) = cache_arc.lock() {
                    cache.insert(ip, vec!["probing path...".to_string()]);
                }
                let _ = std::thread::Builder::new()
                    .name("pktwatch-probe".to_string())
                    .stack_size(4 * 1024 * 1024)
                    .spawn(move || {
                        let ip_str = ip.to_string();
                        #[cfg(target_os = "windows")]
                        let out = Command::new("tracert")
                            .args(["-d", "-h", "12", "-w", "1000", &ip_str])
                            .output();
                        #[cfg(not(target_os = "windows"))]
                        let out = Command::new("traceroute")
                            .args(["-n", "-m", "12", "-w", "1", &ip_str])
                            .output();

                        let lines = match out {
                            Ok(o) => String::from_utf8_lossy(&o.stdout)
                                .lines()
                                .take(14)
                                .map(|l| l.trim().to_string())
                                .filter(|l| !l.is_empty())
                                .collect(),
                            Err(err) => vec![format!("probe unavailable: {err}")],
                        };
                        if let Ok(mut cache) = cache_arc.lock() {
                            cache.insert(ip, lines);
                        }
                    });
            }
        }
    }

    fn handle_text_input_key(&mut self, key: KeyEvent) {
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
                    self.recheck_live_filter();
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.filter_input.push(c);
                    self.recheck_live_filter();
                }
                _ => {}
            }
            return;
        }

        if self.stream_search_editing {
            match key.code {
                KeyCode::Esc => {
                    self.stream_search_editing = false;
                    self.stream_search_input = self.stream_search_query.clone().unwrap_or_default();
                }
                KeyCode::Enter => {
                    let trimmed = self.stream_search_input.trim().to_string();
                    self.stream_search_query = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    };
                    self.stream_match_index = 0;
                    self.stream_search_editing = false;
                }
                KeyCode::Backspace => {
                    self.stream_search_input.pop();
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    self.stream_search_input.push(c);
                }
                _ => {}
            }
        }
    }

    fn recheck_live_filter(&mut self) {
        let trimmed = self.filter_input.trim();
        if trimmed.is_empty() {
            self.filter_error = None;
            return;
        }
        match DisplayFilter::parse(trimmed) {
            Ok(df) => {
                self.filter_error = None;
                self.active_filter = Some(df);
                self.active_filter_expr = Some(trimmed.to_string());
                self.selected_packet = 0;
                self.clamp_selections();
            }
            Err(err) => {
                // Keep last valid active_filter active while surfacing syntax error immediately!
                self.filter_error = Some(err);
            }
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

        if self.is_text_input_focused() {
            self.handle_text_input_key(key);
            return;
        }

        match self.mode {
            UiMode::InterfacePicker => {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                    self.should_quit = true;
                }
            }
            UiMode::Dashboard => self.handle_dashboard_key(key),
            UiMode::Inspector(sub) => self.handle_inspector_key(sub, key),
        }
    }

    fn handle_dashboard_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('1') => {
                self.clear_status();
                self.active_tab = Tab::Packets;
            }
            KeyCode::Char('2') => {
                self.clear_status();
                self.active_tab = Tab::Alerts;
            }
            KeyCode::Char('3') => {
                self.clear_status();
                self.active_tab = Tab::Flows;
            }
            KeyCode::Char('4') => {
                self.clear_status();
                self.active_tab = Tab::Pqc;
            }
            KeyCode::Char('5') => {
                self.clear_status();
                self.active_tab = Tab::Beacons;
            }
            KeyCode::Char('6') => {
                self.clear_status();
                self.active_tab = Tab::NetworkMap;
            }
            KeyCode::Tab => {
                self.clear_status();
                self.active_tab = self.active_tab.next();
            }
            KeyCode::BackTab => {
                self.clear_status();
                self.active_tab = self.active_tab.prev();
            }
            KeyCode::Char('/') => {
                self.filter_editing = true;
                self.filter_error = None;
                self.filter_input = self.active_filter_expr.clone().unwrap_or_default();
            }
            KeyCode::Char('F') => self.apply_quick_filter(),
            KeyCode::Char('f') => {
                if self.active_tab == Tab::NetworkMap {
                    self.netmap_filter = self.netmap_filter.next();
                    self.selected_netmap_node = 0;
                    self.selected_netmap_interaction = 0;
                    self.sync_netmap_node_id();
                    self.clamp_selections();
                }
            }
            KeyCode::Char('x') | KeyCode::Char('E') => self.trigger_export(),
            KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Home => {
                *self.current_selection_mut() = 0;
                if self.active_tab == Tab::NetworkMap
                    && self.netmap_focus == NetworkPaneFocus::Nodes
                {
                    self.selected_netmap_interaction = 0;
                    self.sync_netmap_node_id();
                }
                self.clamp_selections();
            }
            KeyCode::Char('g') => {
                if self.active_tab == Tab::NetworkMap {
                    self.render_dot_svg();
                } else {
                    *self.current_selection_mut() = 0;
                    self.clamp_selections();
                }
            }
            KeyCode::End | KeyCode::Char('G') => {
                let len = self.current_list_len();
                *self.current_selection_mut() = len.saturating_sub(1);
                if self.active_tab == Tab::NetworkMap
                    && self.netmap_focus == NetworkPaneFocus::Nodes
                {
                    self.selected_netmap_interaction = 0;
                    self.sync_netmap_node_id();
                }
                self.clamp_selections();
            }
            KeyCode::Left => {
                if self.active_tab == Tab::NetworkMap {
                    self.netmap_focus = NetworkPaneFocus::Nodes;
                } else if self.active_tab == Tab::Packets {
                    self.selected_layer = self.selected_layer.saturating_sub(1);
                }
            }
            KeyCode::Char('h') => {
                if self.active_tab == Tab::NetworkMap {
                    self.netmap_focus = NetworkPaneFocus::Nodes;
                } else if self.active_tab == Tab::Packets {
                    self.selected_layer = self.selected_layer.saturating_sub(1);
                }
            }
            KeyCode::Right => {
                if self.active_tab == Tab::NetworkMap {
                    self.netmap_focus = NetworkPaneFocus::Interactions;
                } else if self.active_tab == Tab::Packets {
                    let max_layer = self
                        .filtered_packet_indices()
                        .get(self.selected_packet)
                        .and_then(|&idx| self.snapshot.packets.get(idx))
                        .map_or(0, |p| p.layers.len().saturating_sub(1));
                    self.selected_layer = self.selected_layer.saturating_add(1).min(max_layer);
                }
            }
            KeyCode::Char('l') => {
                if self.active_tab == Tab::NetworkMap {
                    self.netmap_layout = self.netmap_layout.toggle();
                    let label = self.netmap_layout.label();
                    self.set_status(format!("Network Map layout: {label}"));
                } else if self.active_tab == Tab::Packets {
                    let max_layer = self
                        .filtered_packet_indices()
                        .get(self.selected_packet)
                        .and_then(|&idx| self.snapshot.packets.get(idx))
                        .map_or(0, |p| p.layers.len().saturating_sub(1));
                    self.selected_layer = self.selected_layer.saturating_add(1).min(max_layer);
                }
            }
            KeyCode::Char('y') => {
                if self.active_tab == Tab::NetworkMap {
                    self.copy_dot_to_clipboard();
                }
            }
            KeyCode::Char('s') => {
                if self.active_tab == Tab::NetworkMap {
                    let _ = self.save_dot_file();
                } else if self.active_tab == Tab::Flows {
                    self.flow_sort_by_packets = !self.flow_sort_by_packets;
                }
            }
            KeyCode::Char('p') | KeyCode::Char('e') => {
                if self.active_tab == Tab::Packets {
                    self.packet_detail_visible = !self.packet_detail_visible;
                }
            }
            KeyCode::Enter => {
                if self.active_tab == Tab::NetworkMap {
                    self.open_netmap_selection();
                } else {
                    self.inspector_flow_override = None;
                    self.inspector_scope = InspectorScope::PerFlow;
                    self.open_inspector_for_selection();
                }
            }
            _ => {}
        }
    }

    pub fn open_netmap_selection(&mut self) {
        let Some(node) = self.selected_netmap_node_item().cloned() else {
            return;
        };
        let interactions = self.netmap_interactions_for_node(&node);
        let Some((edge, _)) = interactions
            .get(self.selected_netmap_interaction)
            .or_else(|| interactions.first())
        else {
            if let Ok(ip) = node.id.parse::<IpAddr>() {
                let expr = format!("ip=={ip}");
                if let Ok(df) = DisplayFilter::parse(&expr) {
                    self.active_filter = Some(df);
                    self.active_filter_expr = Some(expr.clone());
                    self.filter_input = expr;
                    self.filter_error = None;
                    self.active_tab = Tab::Packets;
                    self.selected_packet = 0;
                    self.clamp_selections();
                }
            }
            return;
        };
        let edge_cloned = (*edge).clone();
        if let Some(flow) = self.find_matching_flow_for_edge(&edge_cloned).cloned() {
            self.inspector_flow_override = Some(FlowTraceKey::from_tracked(&flow));
            self.inspector_scope = InspectorScope::PerFlow;
            self.open_inspector_for_selection();
            return;
        }
        let expr = format!("ip=={} and ip=={}", edge_cloned.src_id, edge_cloned.dst_id);
        if let Ok(df) = DisplayFilter::parse(&expr) {
            self.active_filter = Some(df);
            self.active_filter_expr = Some(expr.clone());
            self.filter_input = expr.clone();
            self.filter_error = None;
            self.active_tab = Tab::Packets;
            self.selected_packet = 0;
            self.clamp_selections();
            self.set_status(format!("Filtered Packets: {expr}"));
        }
    }

    pub fn open_inspector_for_selection(&mut self) {
        self.clear_status();
        self.dot_scroll = 0;
        self.travel_scroll = 0;
        self.stream_scroll = 0;
        self.tree_cursor = 0;
        self.mode = UiMode::Inspector(InspectorTab::Tree);
    }

    fn handle_inspector_key(&mut self, sub: InspectorTab, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.clear_status();
                self.mode = UiMode::Dashboard;
                self.inspector_flow_override = None;
            }
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('1') => {
                self.clear_status();
                self.mode = UiMode::Inspector(InspectorTab::Tree);
            }
            KeyCode::Char('2') => {
                self.clear_status();
                self.mode = UiMode::Inspector(InspectorTab::Graph);
            }
            KeyCode::Char('3') => {
                self.clear_status();
                self.mode = UiMode::Inspector(InspectorTab::Travel);
                self.maybe_spawn_active_probe();
            }
            KeyCode::Char('4') => {
                self.clear_status();
                self.mode = UiMode::Inspector(InspectorTab::Stream);
            }
            KeyCode::Tab => {
                self.clear_status();
                let next = sub.next();
                self.mode = UiMode::Inspector(next);
                if next == InspectorTab::Travel {
                    self.maybe_spawn_active_probe();
                }
            }
            KeyCode::BackTab => {
                self.clear_status();
                let prev = sub.prev();
                self.mode = UiMode::Inspector(prev);
                if prev == InspectorTab::Travel {
                    self.maybe_spawn_active_probe();
                }
            }
            KeyCode::Char('x') | KeyCode::Char('E') => self.trigger_export(),
            _ => match sub {
                InspectorTab::Tree => self.handle_inspector_tree_key(key),
                InspectorTab::Graph => match key.code {
                    KeyCode::Char('m') => {
                        self.inspector_scope = self.inspector_scope.toggle();
                        self.dot_scroll = 0;
                    }
                    KeyCode::Char('v') => {
                        self.inspector_dot_visual = !self.inspector_dot_visual;
                        self.dot_scroll = 0;
                    }
                    KeyCode::Char('y') => self.copy_dot_to_clipboard(),
                    KeyCode::Char('s') => {
                        let _ = self.save_dot_file();
                    }
                    KeyCode::Char('g') => self.render_dot_svg(),
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.dot_scroll = self.dot_scroll.saturating_add(1);
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.dot_scroll = self.dot_scroll.saturating_sub(1);
                    }
                    _ => {}
                },
                InspectorTab::Travel => match key.code {
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.travel_scroll = self.travel_scroll.saturating_add(1);
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.travel_scroll = self.travel_scroll.saturating_sub(1);
                    }
                    KeyCode::Char('p') => self.maybe_spawn_active_probe(),
                    _ => {}
                },
                InspectorTab::Stream => match key.code {
                    KeyCode::Char('/') => {
                        self.stream_search_editing = true;
                        self.stream_search_input =
                            self.stream_search_query.clone().unwrap_or_default();
                    }
                    KeyCode::Char('m') => self.stream_mode = self.stream_mode.next(),
                    KeyCode::Char('n') => {
                        self.stream_match_index = self.stream_match_index.saturating_add(1);
                    }
                    KeyCode::Char('N') => {
                        self.stream_match_index = self.stream_match_index.saturating_sub(1);
                    }
                    KeyCode::Char('s') | KeyCode::Char('w') => self.save_follow_stream_file(),
                    KeyCode::Char('j') | KeyCode::Down => {
                        self.stream_scroll = self.stream_scroll.saturating_add(1);
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.stream_scroll = self.stream_scroll.saturating_sub(1);
                    }
                    _ => {}
                },
            },
        }
    }

    fn handle_inspector_tree_key(&mut self, key: KeyEvent) {
        let Some(pkt) = self.selected_packet_row().cloned() else {
            return;
        };
        let items = self.visible_tree_items(&pkt);
        if items.is_empty() {
            return;
        }
        let max_cursor = items.len().saturating_sub(1);

        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                self.tree_cursor = self.tree_cursor.saturating_add(1).min(max_cursor);
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.tree_cursor = self.tree_cursor.saturating_sub(1);
            }
            KeyCode::Char(' ') => {
                if let Some(item) = items.get(self.tree_cursor).copied() {
                    match item {
                        TreeCursorItem::Layer(l) => {
                            if !self.expanded_layers.remove(&l) {
                                self.expanded_layers.insert(l);
                            }
                            self.clamp_selections();
                        }
                        TreeCursorItem::Field(l, f) => {
                            let has_children = pkt
                                .layers
                                .get(l)
                                .and_then(|node| node.fields.get(f))
                                .is_some_and(|field| !field.children.is_empty());
                            if has_children {
                                if !self.expanded_fields.remove(&(l, f)) {
                                    self.expanded_fields.insert((l, f));
                                }
                                self.clamp_selections();
                            }
                        }
                        TreeCursorItem::SubField(l, f, _) => {
                            self.expanded_fields.remove(&(l, f));
                            let updated = self.visible_tree_items(&pkt);
                            if let Some(parent_pos) = updated
                                .iter()
                                .position(|it| matches!(it, TreeCursorItem::Field(li, fi) if *li == l && *fi == f))
                            {
                                self.tree_cursor = parent_pos;
                            }
                            self.clamp_selections();
                        }
                    }
                }
            }
            KeyCode::Char('l') | KeyCode::Right => {
                if let Some(item) = items.get(self.tree_cursor).copied() {
                    match item {
                        TreeCursorItem::Layer(l) => {
                            if !self.expanded_layers.contains(&l) {
                                self.expanded_layers.insert(l);
                            } else if self.tree_cursor.saturating_add(1)
                                < self.visible_tree_items(&pkt).len()
                            {
                                self.tree_cursor = self.tree_cursor.saturating_add(1);
                            }
                        }
                        TreeCursorItem::Field(l, f) => {
                            let has_children = pkt
                                .layers
                                .get(l)
                                .and_then(|node| node.fields.get(f))
                                .is_some_and(|field| !field.children.is_empty());
                            if has_children {
                                if !self.expanded_fields.contains(&(l, f)) {
                                    self.expanded_fields.insert((l, f));
                                } else if self.tree_cursor.saturating_add(1)
                                    < self.visible_tree_items(&pkt).len()
                                {
                                    self.tree_cursor = self.tree_cursor.saturating_add(1);
                                }
                            }
                        }
                        TreeCursorItem::SubField(_, _, _) => {}
                    }
                }
            }
            KeyCode::Char('h') | KeyCode::Left => {
                if let Some(item) = items.get(self.tree_cursor).copied() {
                    match item {
                        TreeCursorItem::SubField(l, f, _) => {
                            if let Some(parent_pos) = items.iter().position(
                                |it| matches!(it, TreeCursorItem::Field(li, fi) if *li == l && *fi == f),
                            ) {
                                self.tree_cursor = parent_pos;
                            }
                        }
                        TreeCursorItem::Field(l, f) => {
                            if self.expanded_fields.contains(&(l, f)) {
                                self.expanded_fields.remove(&(l, f));
                            } else if let Some(parent_pos) = items
                                .iter()
                                .position(|it| matches!(it, TreeCursorItem::Layer(idx) if *idx == l))
                            {
                                self.tree_cursor = parent_pos;
                            }
                        }
                        TreeCursorItem::Layer(l) => {
                            self.expanded_layers.remove(&l);
                        }
                    }
                }
            }
            _ => {}
        }

        let updated = self.visible_tree_items(&pkt);
        if let Some(item) = updated.get(self.tree_cursor) {
            self.selected_layer = match item {
                TreeCursorItem::Layer(l)
                | TreeCursorItem::Field(l, _)
                | TreeCursorItem::SubField(l, _, _) => *l,
            };
        }
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent) {
        if self.is_text_input_focused() {
            return;
        }
        match self.mode {
            UiMode::InterfacePicker => {}
            UiMode::Dashboard => self.handle_dashboard_mouse(mouse),
            UiMode::Inspector(sub) => self.handle_inspector_mouse(sub, mouse),
        }
    }

    fn point_in_rect(col: u16, row: u16, rect: Rect) -> bool {
        rect.width > 0
            && rect.height > 0
            && col >= rect.x
            && col < rect.x.saturating_add(rect.width)
            && row >= rect.y
            && row < rect.y.saturating_add(rect.height)
    }

    fn handle_dashboard_mouse(&mut self, mouse: MouseEvent) {
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                for &(tab, rect) in &self.hitboxes.dashboard_tabs {
                    if Self::point_in_rect(mouse.column, mouse.row, rect) {
                        self.clear_status();
                        self.active_tab = tab;
                        return;
                    }
                }
                if self.active_tab == Tab::NetworkMap {
                    if Self::point_in_rect(mouse.column, mouse.row, self.hitboxes.netmap_left_pane)
                    {
                        self.netmap_focus = NetworkPaneFocus::Nodes;
                    } else if Self::point_in_rect(
                        mouse.column,
                        mouse.row,
                        self.hitboxes.netmap_right_pane,
                    ) {
                        self.netmap_focus = NetworkPaneFocus::Interactions;
                    }
                    let ibody = self.hitboxes.netmap_interaction_body;
                    if Self::point_in_rect(mouse.column, mouse.row, ibody) {
                        let rel_y = usize::from(mouse.row.saturating_sub(ibody.y));
                        let row_idx = self
                            .hitboxes
                            .netmap_interaction_offset
                            .saturating_add(rel_y);
                        let int_len = self
                            .selected_netmap_node_item()
                            .map(|n| self.netmap_interactions_for_node(n).len())
                            .unwrap_or(0);
                        if row_idx < int_len {
                            let now = Instant::now();
                            let was_same = self.selected_netmap_interaction == row_idx
                                && self.last_click.is_some_and(|(t, idx, ts)| {
                                    t == Tab::NetworkMap
                                        && idx == row_idx
                                        && now.duration_since(ts) <= Duration::from_millis(500)
                                });
                            self.selected_netmap_interaction = row_idx;
                            self.last_click = Some((Tab::NetworkMap, row_idx, now));
                            if was_same {
                                self.open_netmap_selection();
                            }
                        }
                    }
                    return;
                }
                let body = self.hitboxes.dashboard_body;
                if Self::point_in_rect(mouse.column, mouse.row, body) {
                    let rel_y = usize::from(mouse.row.saturating_sub(body.y));
                    let row_idx = if self.active_tab == Tab::Alerts {
                        let card_h = usize::from(self.hitboxes.dashboard_card_height.max(1));
                        self.hitboxes
                            .dashboard_scroll_offset
                            .saturating_add(rel_y / card_h)
                    } else {
                        self.hitboxes.dashboard_scroll_offset.saturating_add(rel_y)
                    };
                    let len = self.current_list_len();
                    if row_idx < len {
                        let now = Instant::now();
                        let was_same = *self.current_selection_mut() == row_idx
                            && self.last_click.is_some_and(|(t, idx, ts)| {
                                t == self.active_tab
                                    && idx == row_idx
                                    && now.duration_since(ts) <= Duration::from_millis(500)
                            });
                        let already_selected = *self.current_selection_mut() == row_idx;
                        *self.current_selection_mut() = row_idx;
                        self.clamp_selections();
                        self.last_click = Some((self.active_tab, row_idx, now));
                        if was_same || already_selected {
                            self.open_inspector_for_selection();
                        }
                    }
                }
            }
            MouseEventKind::Down(MouseButton::Right) => {
                let body = self.hitboxes.dashboard_body;
                if Self::point_in_rect(mouse.column, mouse.row, body) {
                    let rel_y = usize::from(mouse.row.saturating_sub(body.y));
                    let row_idx = self.hitboxes.dashboard_scroll_offset.saturating_add(rel_y);
                    if row_idx < self.current_list_len() {
                        *self.current_selection_mut() = row_idx;
                        self.clamp_selections();
                        self.apply_quick_filter();
                    }
                }
            }
            MouseEventKind::ScrollDown => self.move_selection(1),
            MouseEventKind::ScrollUp => self.move_selection(-1),
            _ => {}
        }
    }

    fn handle_inspector_mouse(&mut self, sub: InspectorTab, mouse: MouseEvent) {
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                for &(itab, rect) in &self.hitboxes.inspector_tabs {
                    if Self::point_in_rect(mouse.column, mouse.row, rect) {
                        self.clear_status();
                        self.mode = UiMode::Inspector(itab);
                        if itab == InspectorTab::Travel {
                            self.maybe_spawn_active_probe();
                        }
                        return;
                    }
                }
                if sub == InspectorTab::Tree
                    && Self::point_in_rect(
                        mouse.column,
                        mouse.row,
                        self.hitboxes.inspector_tree_body,
                    )
                {
                    let rel_y = usize::from(
                        mouse
                            .row
                            .saturating_sub(self.hitboxes.inspector_tree_body.y),
                    );
                    let idx = self.hitboxes.inspector_tree_offset.saturating_add(rel_y);
                    if let Some(pkt) = self.selected_packet_row().cloned() {
                        let items = self.visible_tree_items(&pkt);
                        if idx < items.len() {
                            self.tree_cursor = idx;
                            if let Some(item) = items.get(idx) {
                                self.selected_layer = match item {
                                    TreeCursorItem::Layer(l)
                                    | TreeCursorItem::Field(l, _)
                                    | TreeCursorItem::SubField(l, _, _) => *l,
                                };
                            }
                        }
                    }
                }
            }
            MouseEventKind::ScrollDown => match sub {
                InspectorTab::Tree => {
                    if let Some(pkt) = self.selected_packet_row().cloned() {
                        let max_c = self.visible_tree_items(&pkt).len().saturating_sub(1);
                        self.tree_cursor = self.tree_cursor.saturating_add(1).min(max_c);
                    }
                }
                InspectorTab::Graph => self.dot_scroll = self.dot_scroll.saturating_add(1),
                InspectorTab::Travel => self.travel_scroll = self.travel_scroll.saturating_add(1),
                InspectorTab::Stream => self.stream_scroll = self.stream_scroll.saturating_add(1),
            },
            MouseEventKind::ScrollUp => match sub {
                InspectorTab::Tree => self.tree_cursor = self.tree_cursor.saturating_sub(1),
                InspectorTab::Graph => self.dot_scroll = self.dot_scroll.saturating_sub(1),
                InspectorTab::Travel => self.travel_scroll = self.travel_scroll.saturating_sub(1),
                InspectorTab::Stream => self.stream_scroll = self.stream_scroll.saturating_sub(1),
            },
            _ => {}
        }
    }
}

#[cfg(not(test))]
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let idx0 = ((triple >> 18) & 0x3F) as usize;
        let idx1 = ((triple >> 12) & 0x3F) as usize;
        let idx2 = ((triple >> 6) & 0x3F) as usize;
        let idx3 = (triple & 0x3F) as usize;
        out.push(char::from(*TABLE.get(idx0).unwrap_or(&b'A')));
        out.push(char::from(*TABLE.get(idx1).unwrap_or(&b'A')));
        if chunk.len() > 1 {
            out.push(char::from(*TABLE.get(idx2).unwrap_or(&b'=')));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(*TABLE.get(idx3).unwrap_or(&b'=')));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(not(test))]
fn try_system_clipboard(text: &str) -> bool {
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &[&str])] = &[("clip", &[])];
    #[cfg(all(unix, not(target_os = "macos")))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    for (cmd, args) in candidates {
        if let Ok(mut child) = Command::new(cmd)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    drop(stdin);
                    let _ = child.wait();
                    return true;
                }
            }
        }
    }
    false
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

fn find_ascii_line_span(haystack: &[u8], prefix_ci: &[u8]) -> Option<ByteSpan> {
    let text = std::str::from_utf8(haystack).ok()?;
    let prefix_str = std::str::from_utf8(prefix_ci).ok()?;
    let mut offset = 0usize;
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.len() >= prefix_str.len()
            && line
                .get(..prefix_str.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(prefix_str))
        {
            return Some(ByteSpan::new(offset, line.len()));
        }
        offset = offset.saturating_add(raw_line.len()).saturating_add(1);
    }
    None
}

pub fn build_packet_row(
    raw: &RawPacket,
    analysis: &PacketAnalysis,
    base_ts_ns: i64,
) -> PacketRowSnapshot {
    let time_display = format_timestamp(raw.timestamp_ns, base_ts_ns);
    let offsets = analysis.decoded.layer_offsets;
    let raw_cap = raw.data.len().min(MAX_UI_RAW_BYTES);
    let raw_bytes = raw.data.get(..raw_cap).unwrap_or(&[]).to_vec();
    let span_of = |off: usize, len: usize| ByteSpan::clamped(off, len, raw_cap);

    let l2_end = offsets.l2_len.min(raw_cap);
    let l3_off = offsets.l3_offset.min(raw_cap);
    let l3_end = l3_off.saturating_add(offsets.l3_len).min(raw_cap);
    let l4_off = offsets.l4_offset.min(raw_cap);
    let l4_end = l4_off.saturating_add(offsets.l4_len).min(raw_cap);
    let payload_off = offsets.payload_offset.min(raw_cap);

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

    let empty_locals: HashSet<IpAddr> = HashSet::new();
    let flow_trace_key = match (&analysis.decoded.network, &analysis.decoded.transport) {
        (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Tcp(t))) => {
            let oriented = crate::incident::topology::orient_flow_endpoints(
                *src_ip,
                t.src_port,
                *dst_ip,
                t.dst_port,
                analysis,
                None,
                &empty_locals,
            );
            Some(FlowTraceKey {
                client_ip: oriented.initiator_ip,
                client_port: oriented.initiator_port,
                server_ip: oriented.responder_ip,
                server_port: oriented.responder_port,
                proto: "TCP".to_string(),
            })
        }
        (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Udp(u))) => {
            let oriented = crate::incident::topology::orient_flow_endpoints(
                *src_ip,
                u.src_port,
                *dst_ip,
                u.dst_port,
                analysis,
                None,
                &empty_locals,
            );
            Some(FlowTraceKey {
                client_ip: oriented.initiator_ip,
                client_port: oriented.initiator_port,
                server_ip: oriented.responder_ip,
                server_port: oriented.responder_port,
                proto: if analysis.quic.is_some() {
                    "QUIC".to_string()
                } else {
                    "UDP".to_string()
                },
            })
        }
        _ => None,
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
        || analysis.tcp_health.zero_window
        || matches!(
            &analysis.decoded.transport,
            Some(TransportInfo::Tcp(t)) if t.flags.is_xmas() || t.flags.is_null()
        );

    let mut app_infos: Vec<String> = Vec::new();
    if let Some(q) = &analysis.quic {
        proto = "QUIC".to_string();
        let ver_str = if q.version == QUIC_VERSION_2 {
            "v2"
        } else {
            "v1"
        };
        app_infos.push(format!(
            "QUIC {ver_str} Initial pn={} dcid={}",
            q.packet_number, q.dcid_hex
        ));
    }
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
                if analysis.quic.is_none() {
                    proto = "TLS".to_string();
                } else {
                    proto = "QUIC".to_string();
                }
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
        if analysis.tcp_health.keep_alive {
            s.push_str(" [KEEP-ALIVE]");
        } else if analysis.tcp_health.retransmission {
            s.push_str(" [RETRANS]");
        } else if analysis.tcp_health.duplicate_ack {
            s.push_str(" [DUP-ACK]");
        } else if analysis.tcp_health.out_of_order {
            s.push_str(" [OOO]");
        }
        if analysis.tcp_health.zero_window {
            s.push_str(" [ZERO-WIN]");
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
        span: span_of(0, raw_cap),
        fields: vec![
            ProtocolFieldNode {
                name: "Index".to_string(),
                value: raw.index.to_string(),
                span: None,
                children: Vec::new(),
            },
            ProtocolFieldNode {
                name: "Timestamp".to_string(),
                value: time_display.clone(),
                span: None,
                children: Vec::new(),
            },
            ProtocolFieldNode {
                name: "Wire Len".to_string(),
                value: format!("{} B", raw.orig_len),
                span: span_of(0, raw_cap),
                children: Vec::new(),
            },
            ProtocolFieldNode {
                name: "Link Type".to_string(),
                value: raw.link_type.to_string(),
                span: span_of(0, l2_end),
                children: Vec::new(),
            },
        ],
    });

    if l2_end > 0 {
        let mut l2_fields = Vec::new();
        match raw.link_type {
            LinkType::Ethernet => {
                if let Some(dm) = analysis.decoded.dst_mac {
                    l2_fields.push(ProtocolFieldNode {
                        name: "Dst MAC".to_string(),
                        value: format_mac(dm),
                        span: span_of(0, 6),
                        children: Vec::new(),
                    });
                }
                if let Some(sm) = analysis.decoded.src_mac {
                    l2_fields.push(ProtocolFieldNode {
                        name: "Src MAC".to_string(),
                        value: format_mac(sm),
                        span: span_of(6, 6),
                        children: Vec::new(),
                    });
                }
                l2_fields.push(ProtocolFieldNode {
                    name: "EtherType".to_string(),
                    value: raw_bytes
                        .get(12..14)
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .map(|[b0, b1]| format!("0x{b0:02x}{b1:02x}"))
                        .unwrap_or_else(|| "-".to_string()),
                    span: span_of(12, 2),
                    children: Vec::new(),
                });
                for (v_idx, vid) in analysis.decoded.vlan_ids.iter().enumerate() {
                    let v_off = 14usize.saturating_add(v_idx.saturating_mul(4));
                    l2_fields.push(ProtocolFieldNode {
                        name: format!("VLAN #{v_idx}"),
                        value: vid.to_string(),
                        span: span_of(v_off, 4),
                        children: Vec::new(),
                    });
                }
            }
            LinkType::LinuxSll => {
                if let Some(sm) = analysis.decoded.src_mac {
                    l2_fields.push(ProtocolFieldNode {
                        name: "Src MAC".to_string(),
                        value: format_mac(sm),
                        span: span_of(6, 6),
                        children: Vec::new(),
                    });
                }
                l2_fields.push(ProtocolFieldNode {
                    name: "Protocol".to_string(),
                    value: raw_bytes
                        .get(14..16)
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .map(|[b0, b1]| format!("0x{b0:02x}{b1:02x}"))
                        .unwrap_or_else(|| "-".to_string()),
                    span: span_of(14, 2),
                    children: Vec::new(),
                });
            }
            LinkType::LinuxSll2 => {
                l2_fields.push(ProtocolFieldNode {
                    name: "Protocol".to_string(),
                    value: raw_bytes
                        .get(0..2)
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .map(|[b0, b1]| format!("0x{b0:02x}{b1:02x}"))
                        .unwrap_or_else(|| "-".to_string()),
                    span: span_of(0, 2),
                    children: Vec::new(),
                });
                if let Some(sm) = analysis.decoded.src_mac {
                    l2_fields.push(ProtocolFieldNode {
                        name: "Src MAC".to_string(),
                        value: format_mac(sm),
                        span: span_of(12, 6),
                        children: Vec::new(),
                    });
                }
            }
            _ => {}
        }
        layers.push(ProtocolLayerNode {
            title: format!("Link Layer ({})", raw.link_type),
            span: span_of(0, l2_end),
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
                span: span_of(l3_off, l3_end.saturating_sub(l3_off)),
                fields: vec![
                    ProtocolFieldNode {
                        name: "Operation".to_string(),
                        value: op_name,
                        span: span_of(l3_off.saturating_add(6), 2),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Sender MAC".to_string(),
                        value: format_mac(arp.sender_mac),
                        span: span_of(l3_off.saturating_add(8), 6),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Sender IP".to_string(),
                        value: arp.sender_ip.to_string(),
                        span: span_of(l3_off.saturating_add(14), 4),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Target MAC".to_string(),
                        value: format_mac(arp.target_mac),
                        span: span_of(l3_off.saturating_add(18), 6),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Target IP".to_string(),
                        value: arp.target_ip.to_string(),
                        span: span_of(l3_off.saturating_add(24), 4),
                        children: Vec::new(),
                    },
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
            let fields = if *version == 4 {
                vec![
                    ProtocolFieldNode {
                        name: "Version / IHL".to_string(),
                        value: "IPv4".to_string(),
                        span: span_of(l3_off, 1),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Total Length".to_string(),
                        value: raw_bytes
                            .get(l3_off.saturating_add(2)..l3_off.saturating_add(4))
                            .and_then(|b| <[u8; 2]>::try_from(b).ok())
                            .map(|arr| u16::from_be_bytes(arr).to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        span: span_of(l3_off.saturating_add(2), 2),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "TTL".to_string(),
                        value: ttl.to_string(),
                        span: span_of(l3_off.saturating_add(8), 1),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Protocol".to_string(),
                        value: format!("{proto:?}"),
                        span: span_of(l3_off.saturating_add(9), 1),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Source IP".to_string(),
                        value: src_ip.to_string(),
                        span: span_of(l3_off.saturating_add(12), 4),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Dest IP".to_string(),
                        value: dst_ip.to_string(),
                        span: span_of(l3_off.saturating_add(16), 4),
                        children: Vec::new(),
                    },
                ]
            } else {
                vec![
                    ProtocolFieldNode {
                        name: "Version / Flow".to_string(),
                        value: "IPv6".to_string(),
                        span: span_of(l3_off, 4),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Next Header".to_string(),
                        value: format!("{proto:?}"),
                        span: span_of(l3_off.saturating_add(6), 1),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Hop Limit".to_string(),
                        value: ttl.to_string(),
                        span: span_of(l3_off.saturating_add(7), 1),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Source IP".to_string(),
                        value: src_ip.to_string(),
                        span: span_of(l3_off.saturating_add(8), 16),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Dest IP".to_string(),
                        value: dst_ip.to_string(),
                        span: span_of(l3_off.saturating_add(24), 16),
                        children: Vec::new(),
                    },
                ]
            };
            layers.push(ProtocolLayerNode {
                title: format!("Internet Protocol v{version} ({src_ip} -> {dst_ip})"),
                span: span_of(l3_off, l3_end.saturating_sub(l3_off)),
                fields,
            });
        }
        None => {}
    }

    match &analysis.decoded.transport {
        Some(TransportInfo::Tcp(t)) => {
            let flags_span = span_of(l4_off.saturating_add(13), 1);
            let flag_children = [
                ("CWR", 0x80u8, t.flags.cwr),
                ("ECE", 0x40, t.flags.ece),
                ("URG", 0x20, t.flags.urg),
                ("ACK", 0x10, t.flags.ack),
                ("PSH", 0x08, t.flags.psh),
                ("RST", 0x04, t.flags.rst),
                ("SYN", 0x02, t.flags.syn),
                ("FIN", 0x01, t.flags.fin),
            ]
            .iter()
            .map(|(name, mask, set)| ProtocolFieldNode {
                name: (*name).to_string(),
                value: if *set {
                    format!("1 (Set, 0x{mask:02x})")
                } else {
                    format!("0 (Not set, 0x{mask:02x})")
                },
                span: flags_span,
                children: Vec::new(),
            })
            .collect();
            let mut tcp_fields = vec![
                ProtocolFieldNode {
                    name: "Src Port".to_string(),
                    value: t.src_port.to_string(),
                    span: span_of(l4_off, 2),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Dst Port".to_string(),
                    value: t.dst_port.to_string(),
                    span: span_of(l4_off.saturating_add(2), 2),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Seq".to_string(),
                    value: t.seq.to_string(),
                    span: span_of(l4_off.saturating_add(4), 4),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Ack".to_string(),
                    value: t.ack_num.to_string(),
                    span: span_of(l4_off.saturating_add(8), 4),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Header Len".to_string(),
                    value: format!("{} B", usize::from(t.data_offset).saturating_mul(4)),
                    span: span_of(l4_off.saturating_add(12), 1),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Flags".to_string(),
                    value: format_tcp_flags(t.flags),
                    span: flags_span,
                    children: flag_children,
                },
                ProtocolFieldNode {
                    name: "Window".to_string(),
                    value: t.window.to_string(),
                    span: span_of(l4_off.saturating_add(14), 2),
                    children: Vec::new(),
                },
            ];
            if let Some(svc) = iana_service_name(L4Proto::Tcp, t.dst_port)
                .or_else(|| iana_service_name(L4Proto::Tcp, t.src_port))
            {
                tcp_fields.push(ProtocolFieldNode {
                    name: "IANA Service".to_string(),
                    value: svc.to_string(),
                    span: span_of(l4_off.saturating_add(2), 2),
                    children: Vec::new(),
                });
            }
            if let Some(rtt) = analysis.tcp_health.handshake_rtt_ns {
                tcp_fields.push(ProtocolFieldNode {
                    name: "Handshake RTT".to_string(),
                    value: format_rtt(Some(rtt)),
                    span: None,
                    children: Vec::new(),
                });
            }
            if let Some(srtt) = analysis.tcp_health.srtt_ns {
                tcp_fields.push(ProtocolFieldNode {
                    name: "EWMA RTT".to_string(),
                    value: format_rtt(Some(srtt)),
                    span: None,
                    children: Vec::new(),
                });
            }
            if let Some(jitter) = analysis.tcp_health.rtt_jitter_ns {
                tcp_fields.push(ProtocolFieldNode {
                    name: "RTT Jitter".to_string(),
                    value: format_rtt(Some(jitter)),
                    span: None,
                    children: Vec::new(),
                });
            }
            if analysis.tcp_health.keep_alive {
                tcp_fields.push(ProtocolFieldNode {
                    name: "Health".to_string(),
                    value: "Keep-Alive [KEEP-ALIVE]".to_string(),
                    span: None,
                    children: Vec::new(),
                });
            } else if analysis.tcp_health.retransmission {
                tcp_fields.push(ProtocolFieldNode {
                    name: "Health".to_string(),
                    value: "Retransmission".to_string(),
                    span: None,
                    children: Vec::new(),
                });
            } else if analysis.tcp_health.out_of_order {
                tcp_fields.push(ProtocolFieldNode {
                    name: "Health".to_string(),
                    value: "Out-of-Order".to_string(),
                    span: None,
                    children: Vec::new(),
                });
            } else if analysis.tcp_health.duplicate_ack {
                tcp_fields.push(ProtocolFieldNode {
                    name: "Health".to_string(),
                    value: "Duplicate ACK".to_string(),
                    span: None,
                    children: Vec::new(),
                });
            }
            if analysis.tcp_health.zero_window {
                tcp_fields.push(ProtocolFieldNode {
                    name: "Stall".to_string(),
                    value: "Zero Window".to_string(),
                    span: span_of(l4_off.saturating_add(14), 2),
                    children: Vec::new(),
                });
            }
            layers.push(ProtocolLayerNode {
                title: format!(
                    "TCP ({} -> {}) [{}]",
                    t.src_port,
                    t.dst_port,
                    format_tcp_flags(t.flags)
                ),
                span: span_of(l4_off, l4_end.saturating_sub(l4_off)),
                fields: tcp_fields,
            });
        }
        Some(TransportInfo::Udp(u)) => {
            let mut udp_fields = vec![
                ProtocolFieldNode {
                    name: "Src Port".to_string(),
                    value: u.src_port.to_string(),
                    span: span_of(l4_off, 2),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Dst Port".to_string(),
                    value: u.dst_port.to_string(),
                    span: span_of(l4_off.saturating_add(2), 2),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Length".to_string(),
                    value: u.length.to_string(),
                    span: span_of(l4_off.saturating_add(4), 2),
                    children: Vec::new(),
                },
                ProtocolFieldNode {
                    name: "Checksum".to_string(),
                    value: raw_bytes
                        .get(l4_off.saturating_add(6)..l4_off.saturating_add(8))
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .map(|[b0, b1]| format!("0x{b0:02x}{b1:02x}"))
                        .unwrap_or_else(|| "-".to_string()),
                    span: span_of(l4_off.saturating_add(6), 2),
                    children: Vec::new(),
                },
            ];
            if let Some(svc) = iana_service_name(L4Proto::Udp, u.dst_port)
                .or_else(|| iana_service_name(L4Proto::Udp, u.src_port))
            {
                udp_fields.push(ProtocolFieldNode {
                    name: "IANA Service".to_string(),
                    value: svc.to_string(),
                    span: span_of(l4_off.saturating_add(2), 2),
                    children: Vec::new(),
                });
            }
            layers.push(ProtocolLayerNode {
                title: format!("UDP ({} -> {}) len={}", u.src_port, u.dst_port, u.length),
                span: span_of(l4_off, l4_end.saturating_sub(l4_off)),
                fields: udp_fields,
            });
            if let Some(q) = &analysis.quic {
                let ver_label = if q.version == QUIC_VERSION_2 {
                    "QUIC v2 (0x6b3343cf)"
                } else {
                    "QUIC v1 (0x00000001)"
                };
                layers.push(ProtocolLayerNode {
                    title: format!("{ver_label} Initial"),
                    span: span_of(payload_off, analysis.decoded.payload.len()),
                    fields: vec![
                        ProtocolFieldNode {
                            name: "Version".to_string(),
                            value: ver_label.to_string(),
                            span: span_of(payload_off.saturating_add(1), 4),
                            children: Vec::new(),
                        },
                        ProtocolFieldNode {
                            name: "DCID".to_string(),
                            value: q.dcid_hex.clone(),
                            span: None,
                            children: Vec::new(),
                        },
                        ProtocolFieldNode {
                            name: "Packet Number".to_string(),
                            value: q.packet_number.to_string(),
                            span: None,
                            children: Vec::new(),
                        },
                        ProtocolFieldNode {
                            name: "CRYPTO Payload".to_string(),
                            value: format!("{} bytes (decrypted)", q.crypto_bytes_len),
                            span: None,
                            children: Vec::new(),
                        },
                    ],
                });
            }
        }
        Some(TransportInfo::Icmp) => {
            layers.push(ProtocolLayerNode {
                title: "ICMP".to_string(),
                span: span_of(l4_off, l4_end.saturating_sub(l4_off)),
                fields: vec![
                    ProtocolFieldNode {
                        name: "Type / Code".to_string(),
                        value: raw_bytes
                            .get(l4_off..l4_off.saturating_add(2))
                            .and_then(|b| <[u8; 2]>::try_from(b).ok())
                            .map(|[t, c]| format!("{t} / {c}"))
                            .unwrap_or_else(|| "-".to_string()),
                        span: span_of(l4_off, 2),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Checksum".to_string(),
                        value: raw_bytes
                            .get(l4_off.saturating_add(2)..l4_off.saturating_add(4))
                            .and_then(|b| <[u8; 2]>::try_from(b).ok())
                            .map(|[b0, b1]| format!("0x{b0:02x}{b1:02x}"))
                            .unwrap_or_else(|| "-".to_string()),
                        span: span_of(l4_off.saturating_add(2), 2),
                        children: Vec::new(),
                    },
                    ProtocolFieldNode {
                        name: "Payload Len".to_string(),
                        value: analysis.decoded.payload.len().to_string(),
                        span: span_of(payload_off, analysis.decoded.payload.len()),
                        children: Vec::new(),
                    },
                ],
            });
        }
        _ => {}
    }

    if !analysis.app_events.is_empty() || !analysis.decoded.payload.is_empty() {
        let mut l7_fields = Vec::new();
        let mut l7_title = format!("Payload ({} B)", analysis.decoded.payload.len());
        let pkt_payload = &analysis.decoded.payload;
        let payload_span = span_of(payload_off, pkt_payload.len());

        for ev in &analysis.app_events {
            match ev {
                AppEvent::Dns(dns) => {
                    l7_title = format!(
                        "DNS ({})",
                        if dns.is_response { "Response" } else { "Query" }
                    );
                    let is_tcp_dns =
                        matches!(analysis.decoded.transport, Some(TransportInfo::Tcp(_)));
                    let dns_base = if is_tcp_dns {
                        payload_off.saturating_add(2)
                    } else {
                        payload_off
                    };
                    let single_pkt_dns = (!is_tcp_dns && pkt_payload.len() >= 12)
                        || (is_tcp_dns && pkt_payload.len() >= 14);
                    let dns_span = |sp: Option<ByteSpan>| -> Option<ByteSpan> {
                        if !single_pkt_dns {
                            return None;
                        }
                        sp.and_then(|s| span_of(dns_base.saturating_add(s.offset), s.len))
                    };

                    l7_fields.push(ProtocolFieldNode {
                        name: "Tx ID".to_string(),
                        value: format!("{:#06x}", dns.id),
                        span: single_pkt_dns.then(|| span_of(dns_base, 2)).flatten(),
                        children: Vec::new(),
                    });
                    l7_fields.push(ProtocolFieldNode {
                        name: "RCODE".to_string(),
                        value: dns.rcode.to_string(),
                        span: single_pkt_dns
                            .then(|| span_of(dns_base.saturating_add(2), 2))
                            .flatten(),
                        children: Vec::new(),
                    });
                    for q in &dns.questions {
                        let sp = dns_span(q.span);
                        let suffix = if sp.is_none() {
                            " [reassembled stream]"
                        } else {
                            ""
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: "Question".to_string(),
                            value: format!("{} ({:?}){suffix}", q.name, q.qtype),
                            span: sp,
                            children: Vec::new(),
                        });
                    }
                    for ans in &dns.answers {
                        let sp = dns_span(ans.span);
                        let suffix = if sp.is_none() {
                            " [reassembled stream]"
                        } else {
                            ""
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: "Answer".to_string(),
                            value: format!("{} -> {:?}{suffix}", ans.name, ans.rdata),
                            span: sp,
                            children: Vec::new(),
                        });
                    }
                }
                AppEvent::Http { message, .. } => {
                    l7_title = "HTTP/1.x".to_string();
                    let first_line_span = if !pkt_payload.is_empty()
                        && crate::decode::http::looks_like_http_prefix(pkt_payload)
                    {
                        pkt_payload
                            .windows(2)
                            .position(|w| w == b"\r\n")
                            .and_then(|end| span_of(payload_off, end))
                    } else {
                        None
                    };
                    let (req_name, req_val) = match &message.kind {
                        HttpKind::Request {
                            method,
                            path,
                            version,
                        } => ("Request".to_string(), format!("{method} {path} {version}")),
                        HttpKind::Response {
                            version,
                            status_code,
                            reason,
                        } => (
                            "Response".to_string(),
                            format!("{version} {status_code} {reason}"),
                        ),
                    };
                    l7_fields.push(ProtocolFieldNode {
                        name: req_name,
                        value: if first_line_span.is_none() {
                            format!("{req_val} [reassembled stream]")
                        } else {
                            req_val
                        },
                        span: first_line_span,
                        children: Vec::new(),
                    });

                    let mut add_http_header = |name: &str, val: &str, prefix: &[u8]| {
                        let rel = find_ascii_line_span(pkt_payload, prefix);
                        let sp =
                            rel.and_then(|s| span_of(payload_off.saturating_add(s.offset), s.len));
                        let disp = if sp.is_none() {
                            format!("{val} [reassembled stream]")
                        } else {
                            val.to_string()
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: name.to_string(),
                            value: disp,
                            span: sp,
                            children: Vec::new(),
                        });
                    };

                    if let Some(h) = &message.host {
                        add_http_header("Host", h, b"host:");
                    }
                    if let Some(ua) = &message.user_agent {
                        add_http_header("User-Agent", ua, b"user-agent:");
                    }
                    if let Some(cred) = &message.auth_credential {
                        add_http_header("Authorization", &cred.preview, b"authorization:");
                    }
                }
                AppEvent::FtpCredential { command, .. } => {
                    l7_title = "FTP Cleartext".to_string();
                    let rel = find_ascii_line_span(pkt_payload, b"USER ")
                        .or_else(|| find_ascii_line_span(pkt_payload, b"PASS "));
                    let sp = rel.and_then(|s| span_of(payload_off.saturating_add(s.offset), s.len));
                    l7_fields.push(ProtocolFieldNode {
                        name: "Command".to_string(),
                        value: if sp.is_none() {
                            format!("{command} [reassembled stream]")
                        } else {
                            (*command).to_string()
                        },
                        span: sp,
                        children: Vec::new(),
                    });
                }
                AppEvent::TlsHandshake {
                    audit,
                    client_hello,
                    server_hello,
                    ..
                } => {
                    l7_title = format!("TLS Handshake [{}]", audit.status);
                    let active_spans = client_hello
                        .as_ref()
                        .map(|c| &c.field_spans)
                        .or_else(|| server_hello.as_ref().map(|s| &s.field_spans));
                    let single_pkt_tls = active_spans.is_some_and(|fs| {
                        fs.body_offset.is_some()
                            && looks_like_tls_handshake_record(pkt_payload)
                            && pkt_payload.len() >= fs.record_len
                    });
                    let tls_field_span = |rel_span: Option<ByteSpan>| -> Option<ByteSpan> {
                        if !single_pkt_tls {
                            return None;
                        }
                        let body_off = active_spans?.body_offset?;
                        let s = rel_span?;
                        span_of(
                            payload_off
                                .saturating_add(body_off)
                                .saturating_add(s.offset),
                            s.len,
                        )
                    };

                    if let Some(sni) = &audit.sni {
                        let sp = tls_field_span(
                            client_hello.as_ref().and_then(|c| c.field_spans.sni_span),
                        );
                        let val = if sp.is_none() {
                            format!("{sni} [reassembled stream]")
                        } else {
                            sni.clone()
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: "SNI".to_string(),
                            value: val,
                            span: sp,
                            children: Vec::new(),
                        });
                    }
                    if let Some(ja4) = &audit.ja4 {
                        let sp = if single_pkt_tls { payload_span } else { None };
                        let suffix = if sp.is_none() {
                            " [reassembled stream]"
                        } else {
                            ""
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: "JA4".to_string(),
                            value: format!("{}{suffix}", ja4.ja4),
                            span: sp,
                            children: Vec::new(),
                        });
                        l7_fields.push(ProtocolFieldNode {
                            name: "JA4 Raw".to_string(),
                            value: format!("{}{suffix}", ja4.ja4_raw),
                            span: sp,
                            children: Vec::new(),
                        });
                    }
                    l7_fields.push(ProtocolFieldNode {
                        name: "PQC Status".to_string(),
                        value: audit.status.to_string(),
                        span: if single_pkt_tls {
                            tls_field_span(
                                server_hello
                                    .as_ref()
                                    .and_then(|s| s.field_spans.key_share_span)
                                    .or_else(|| {
                                        client_hello
                                            .as_ref()
                                            .and_then(|c| c.field_spans.key_share_span)
                                    }),
                            )
                        } else {
                            None
                        },
                        children: Vec::new(),
                    });
                    if let Some(g) = audit.negotiated_group {
                        let sp = tls_field_span(
                            server_hello
                                .as_ref()
                                .and_then(|s| s.field_spans.key_share_span),
                        );
                        let suffix = if sp.is_none() {
                            " [reassembled stream]"
                        } else {
                            ""
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: "Negotiated Group".to_string(),
                            value: format!("{} ({g:#06x}){suffix}", named_group_name(g)),
                            span: sp,
                            children: Vec::new(),
                        });
                    }
                    if audit.hrr_seen {
                        l7_fields.push(ProtocolFieldNode {
                            name: "HRR".to_string(),
                            value: "HelloRetryRequest observed".to_string(),
                            span: None,
                            children: Vec::new(),
                        });
                    }
                    if let Some(ch) = client_hello {
                        let groups: Vec<String> = ch
                            .supported_groups
                            .iter()
                            .map(|&g| format!("{}({g:#06x})", named_group_name(g)))
                            .collect();
                        if !groups.is_empty() {
                            let sp = tls_field_span(ch.field_spans.groups_span);
                            let suffix = if sp.is_none() {
                                " [reassembled stream]"
                            } else {
                                ""
                            };
                            l7_fields.push(ProtocolFieldNode {
                                name: "Offered Groups".to_string(),
                                value: format!("{}{suffix}", groups.join(", ")),
                                span: sp,
                                children: Vec::new(),
                            });
                        }
                    }
                    if let Some(sh) = server_hello {
                        let sp = tls_field_span(sh.field_spans.cipher_span);
                        let suffix = if sp.is_none() {
                            " [reassembled stream]"
                        } else {
                            ""
                        };
                        l7_fields.push(ProtocolFieldNode {
                            name: "Cipher".to_string(),
                            value: format!("{:#06x}{suffix}", sh.cipher_suite),
                            span: sp,
                            children: Vec::new(),
                        });
                    }
                }
            }
        }
        if l7_fields.is_empty() {
            l7_fields.push(ProtocolFieldNode {
                name: "Raw Payload".to_string(),
                value: format!("{} bytes", analysis.decoded.payload.len()),
                span: payload_span,
                children: Vec::new(),
            });
        }

        layers.push(ProtocolLayerNode {
            title: l7_title,
            span: payload_span,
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
        link_type: raw.link_type,
        interface: raw.interface.clone(),
        flow_trace_key,
        raw_bytes,
        layers,
        filter_target: PacketFilterTarget::from_analysis(analysis),
    }
}

pub fn read_default_gateway_linux() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let content = fs::read_to_string("/proc/net/route").ok()?;
        for line in content.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let iface = cols.next()?;
            let dest = cols.next()?;
            let gw_hex = cols.next()?;
            let flags_str = cols.next()?;
            if dest == "00000000" {
                let flags = u32::from_str_radix(flags_str, 16).ok()?;
                if (flags & 0x3) == 0x3 {
                    let word = u32::from_str_radix(gw_hex, 16).ok()?;
                    let ip = std::net::Ipv4Addr::from(word.to_ne_bytes());
                    return Some(format!("{ip} via {iface}"));
                }
            }
        }
    }
    None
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
    evidence_dir: PathBuf,
    enable_active_probes: bool,
    shared_ring: Option<Arc<Mutex<RingBuffer>>>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let (_guard, mut terminal) = TerminalGuard::enter()?;
    let mut state = AppState::new(initial_snapshot, initial_filter).with_runtime_context(
        evidence_dir,
        enable_active_probes,
        shared_ring,
    );

    while !state.should_quit {
        while let Ok(snap) = ui_rx.try_recv() {
            state.apply_snapshot(snap);
        }
        state.poll_async_status();

        terminal.draw(|frame| views::render(frame, &mut state))?;

        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) => state.handle_key(key),
                Event::Mouse(mouse) => state.handle_mouse(mouse),
                _ => {}
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    Ok(())
}
