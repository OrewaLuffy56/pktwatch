pub mod slicer;
pub mod storyboard;
pub mod topology;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::attribution::{
    is_multicast_broadcast_or_unspecified, L4Proto as AttrL4Proto, ProcessAttributor, ProcessInfo,
};
use crate::config::Severity;
use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::dns::{DnsMessage, DnsRdata};
use crate::decode::enrich::{iana_service_name, IpEnricher};
use crate::decode::http::HttpKind;
use crate::decode::pqc::{PqcAuditStatus, TlsFlowAudit};
use crate::decode::quic::QUIC_VERSION_2;
use crate::decode::tcp_reassembly::FlowKey;
use crate::decode::{L4Proto, NetworkInfo, TransportInfo};
use crate::detect::beacon::BeaconEvaluation;
use crate::detect::rules::BoundedMap;
use crate::detect::ActiveAlert;
use crate::incident::storyboard::IncidentStoryboard;
use crate::incident::topology::{
    orient_flow_endpoints, FlowMetaUpdate, NetworkTopology, NetworkTopologySnapshot,
};

const MAX_CACHE_ENTRIES: usize = 10_000;
pub const MAX_TRANSCRIPT_SESSIONS: usize = 2_000;
pub const MAX_TRANSCRIPT_BYTES_PER_SESSION: usize = 64 * 1024;
pub const MAX_SWIMLANE_EVENTS_PER_SESSION: usize = 128;
const MAX_STREAM_CHUNKS_PER_SESSION: usize = 256;

fn format_tls_version(ver: Option<u16>) -> Option<String> {
    ver.map(|v| match v {
        0x0304 => "TLS 1.3".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0301 => "TLS 1.0".to_string(),
        0x0300 => "SSL 3.0".to_string(),
        other => format!("TLS {other:#06x}"),
    })
}

fn format_mac_bytes(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn estimate_hops_from_ttl(ttl: u8) -> u8 {
    if ttl == 0 {
        return 0;
    }
    if ttl <= 64 {
        64u8.saturating_sub(ttl)
    } else if ttl <= 128 {
        128u8.saturating_sub(ttl)
    } else {
        255u8.saturating_sub(ttl)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StreamDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunk {
    pub direction: StreamDirection,
    pub timestamp_ns: i64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamTranscript {
    pub total_bytes: usize,
    pub truncated: bool,
    pub chunks: Vec<StreamChunk>,
}

impl StreamTranscript {
    pub fn append(&mut self, direction: StreamDirection, timestamp_ns: i64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let remaining = MAX_TRANSCRIPT_BYTES_PER_SESSION.saturating_sub(self.total_bytes);
        if remaining == 0 {
            self.truncated = true;
            return;
        }
        let take = bytes.len().min(remaining);
        if take < bytes.len() {
            self.truncated = true;
        }
        let Some(slice) = bytes.get(..take) else {
            return;
        };
        self.total_bytes = self.total_bytes.saturating_add(slice.len());

        let can_coalesce = self.chunks.last().is_some_and(|last| {
            last.direction == direction
                && (self.chunks.len() >= MAX_STREAM_CHUNKS_PER_SESSION
                    || timestamp_ns.saturating_sub(last.timestamp_ns).abs() < 1_000_000)
        });
        if can_coalesce {
            if let Some(last) = self.chunks.last_mut() {
                last.data.extend_from_slice(slice);
                return;
            }
        }
        if self.chunks.len() < MAX_STREAM_CHUNKS_PER_SESSION {
            self.chunks.push(StreamChunk {
                direction,
                timestamp_ns,
                data: slice.to_vec(),
            });
        } else if let Some(last) = self.chunks.last_mut() {
            last.data.extend_from_slice(slice);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwimlaneEvent {
    pub packet_index: u64,
    pub timestamp_ns: i64,
    pub direction: StreamDirection,
    pub label: String,
    pub detail: String,
    pub is_anomaly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowTraceKey {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub proto: String,
}

impl FlowTraceKey {
    pub fn from_tracked(flow: &TrackedFlow) -> Self {
        Self {
            client_ip: flow.client_ip,
            client_port: flow.client_port,
            server_ip: flow.server_ip,
            server_port: flow.server_port,
            proto: flow.proto.clone(),
        }
    }

    pub fn safe_file_id(&self) -> String {
        let raw = format!(
            "{}_{}-{}_{}-{}",
            self.client_ip, self.client_port, self.server_ip, self.server_port, self.proto
        );
        raw.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiFlowTrace {
    pub key: FlowTraceKey,
    pub transcript: StreamTranscript,
    pub swimlane: Vec<SwimlaneEvent>,
    pub observed_gateway_mac: Option<String>,
    pub estimated_hops: Option<u8>,
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SessionKey {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
    proto_code: u8,
}

impl SessionKey {
    fn new(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16, proto_code: u8) -> Self {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            Self {
                a_ip: src_ip,
                a_port: src_port,
                b_ip: dst_ip,
                b_port: dst_port,
                proto_code,
            }
        } else {
            Self {
                a_ip: dst_ip,
                a_port: dst_port,
                b_ip: src_ip,
                b_port: src_port,
                proto_code,
            }
        }
    }

    fn from_flow(flow: FlowKey, proto_code: u8) -> Self {
        Self::new(
            flow.src_ip,
            flow.src_port,
            flow.dst_ip,
            flow.dst_port,
            proto_code,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedFlow {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub proto: String,
    pub packets: u64,
    pub bytes: u64,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
    pub process: Option<ProcessInfo>,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    pub pqc_status: Option<PqcAuditStatus>,
    pub rtt_ns: Option<i64>,
    #[serde(default)]
    pub srtt_ns: Option<i64>,
    #[serde(default)]
    pub rtt_jitter_ns: Option<i64>,
    pub retransmissions: u64,
    pub duplicate_acks: u64,
    pub out_of_order: u64,
    #[serde(default)]
    pub zero_window_stalls: u64,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub asn_info: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct SessionPathMeta {
    observed_gateway_mac: Option<String>,
    estimated_hops: Option<u8>,
    interface: Option<String>,
}

pub struct CorrelationHub {
    dns_ip_to_domain: BoundedMap<IpAddr, String>,
    tls_by_endpoints: BoundedMap<(IpAddr, IpAddr, u16), TlsFlowAudit>,
    flow_counters: BoundedMap<(IpAddr, IpAddr, u16), (u64, u64)>,
    beacons: BoundedMap<(IpAddr, IpAddr, u16), BeaconEvaluation>,
    tracked_flows: BoundedMap<SessionKey, TrackedFlow>,
    process_by_endpoint: BoundedMap<(IpAddr, IpAddr, u16), ProcessInfo>,
    flow_process_side: BoundedMap<SessionKey, StreamDirection>,
    session_transcripts: BoundedMap<SessionKey, StreamTranscript>,
    session_swimlanes: BoundedMap<SessionKey, Vec<SwimlaneEvent>>,
    session_path_meta: BoundedMap<SessionKey, SessionPathMeta>,
    enricher: IpEnricher,
    topology: NetworkTopology,
    explicit_os_hints_set: bool,
}

impl Default for CorrelationHub {
    fn default() -> Self {
        Self::new()
    }
}

impl CorrelationHub {
    pub fn new() -> Self {
        Self::with_mmdb_paths(&[])
    }

    pub fn with_mmdb_paths(mmdb_paths: &[PathBuf]) -> Self {
        Self {
            dns_ip_to_domain: BoundedMap::new(MAX_CACHE_ENTRIES),
            tls_by_endpoints: BoundedMap::new(MAX_CACHE_ENTRIES),
            flow_counters: BoundedMap::new(MAX_CACHE_ENTRIES),
            beacons: BoundedMap::new(MAX_CACHE_ENTRIES),
            tracked_flows: BoundedMap::new(MAX_CACHE_ENTRIES),
            process_by_endpoint: BoundedMap::new(MAX_CACHE_ENTRIES),
            flow_process_side: BoundedMap::new(MAX_CACHE_ENTRIES),
            session_transcripts: BoundedMap::new(MAX_TRANSCRIPT_SESSIONS),
            session_swimlanes: BoundedMap::new(MAX_TRANSCRIPT_SESSIONS),
            session_path_meta: BoundedMap::new(MAX_TRANSCRIPT_SESSIONS),
            enricher: IpEnricher::from_mmdb_paths(mmdb_paths),
            topology: NetworkTopology::new(),
            explicit_os_hints_set: false,
        }
    }

    pub fn set_enricher(&mut self, enricher: IpEnricher) {
        self.enricher = enricher;
    }

    pub fn set_live_os_hints(&mut self, is_live: bool) {
        if is_live {
            self.topology.enable_live_os_hints();
        }
    }

    pub fn set_os_hints(
        &mut self,
        default_gateway: Option<IpAddr>,
        local_ips: impl IntoIterator<Item = IpAddr>,
    ) {
        self.topology.set_os_hints(default_gateway, local_ips);
        self.explicit_os_hints_set = true;
    }

    pub fn local_ips(&self) -> &HashSet<IpAddr> {
        self.topology.local_ips()
    }

    pub fn topology_snapshot(&self) -> NetworkTopologySnapshot {
        self.topology.snapshot()
    }

    pub fn record_topology_alert(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        severity: Severity,
        is_new: bool,
    ) {
        self.topology.record_alert(src_ip, dst_ip, severity, is_new);
    }

    fn proto_code_and_label(proto: L4Proto) -> (u8, &'static str, Option<AttrL4Proto>) {
        match proto {
            L4Proto::Tcp => (6, "TCP", Some(AttrL4Proto::Tcp)),
            L4Proto::Udp => (17, "UDP", Some(AttrL4Proto::Udp)),
            L4Proto::Icmp => (1, "ICMP", None),
            L4Proto::Other(n) => (n, "OTHER", None),
        }
    }

    fn proto_label_to_code(proto: &str) -> u8 {
        match proto {
            "TCP" => 6,
            "UDP" | "QUIC" => 17,
            "ICMP" => 1,
            _ => 0,
        }
    }

    fn build_swimlane_label_detail(analysis: &PacketAnalysis) -> (String, String, bool) {
        let mut is_anomaly = analysis.tcp_health.retransmission
            || analysis.tcp_health.out_of_order
            || analysis.tcp_health.duplicate_ack
            || analysis.tcp_health.zero_window;

        let mut tags = Vec::new();
        if analysis.tcp_health.keep_alive {
            tags.push("KEEP-ALIVE");
        }
        if analysis.tcp_health.retransmission {
            tags.push("RETRANS");
        }
        if analysis.tcp_health.out_of_order {
            tags.push("OOO");
        }
        if analysis.tcp_health.duplicate_ack {
            tags.push("DUP-ACK");
        }
        if analysis.tcp_health.zero_window {
            tags.push("ZERO-WIN");
        }

        let mut app_label: Option<String> = None;
        for ev in &analysis.app_events {
            match ev {
                AppEvent::TlsHandshake {
                    audit,
                    client_hello,
                    server_hello,
                    ..
                } => {
                    if matches!(
                        audit.status,
                        PqcAuditStatus::PqcDowngrade | PqcAuditStatus::ObsoleteDraftPqc
                    ) {
                        is_anomaly = true;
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
                        "TLS Handshake"
                    };
                    let sni = audit
                        .sni
                        .as_deref()
                        .map(|s| format!(" ({s})"))
                        .unwrap_or_default();
                    app_label = Some(format!("{role}{sni} [{}]", audit.status));
                }
                AppEvent::Http { message, .. } => {
                    app_label = Some(match &message.kind {
                        HttpKind::Request { method, path, .. } => format!("{method} {path}"),
                        HttpKind::Response {
                            status_code,
                            reason,
                            ..
                        } => format!("HTTP {status_code} {reason}"),
                    });
                }
                AppEvent::Dns(dns) => {
                    let qname = dns
                        .questions
                        .first()
                        .map(|q| q.name.as_str())
                        .unwrap_or("-");
                    app_label = Some(format!(
                        "DNS {} {qname}",
                        if dns.is_response { "Resp" } else { "Query" }
                    ));
                }
                AppEvent::FtpCredential { command, .. } => {
                    is_anomaly = true;
                    app_label = Some(format!("FTP {command}"));
                }
            }
        }

        match &analysis.decoded.transport {
            Some(TransportInfo::Tcp(t)) => {
                let mut flags = Vec::new();
                if t.flags.syn {
                    flags.push("SYN");
                }
                if t.flags.ack {
                    flags.push("ACK");
                }
                if t.flags.fin {
                    flags.push("FIN");
                }
                if t.flags.rst {
                    flags.push("RST");
                    is_anomaly = true;
                }
                if t.flags.psh {
                    flags.push("PSH");
                }
                let flag_str = if flags.is_empty() {
                    "NULL".to_string()
                } else {
                    flags.join("|")
                };
                let base_label = app_label.unwrap_or_else(|| flag_str.clone());
                let label = if tags.is_empty() {
                    base_label
                } else {
                    format!("{base_label} [{}]", tags.join(","))
                };
                let detail = format!(
                    "flags={flag_str} seq={} ack={} len={} win={}",
                    t.seq,
                    t.ack_num,
                    analysis.decoded.payload.len(),
                    t.window
                );
                (label, detail, is_anomaly)
            }
            Some(TransportInfo::Udp(u)) => {
                let quic_prefix = analysis.quic.as_ref().map(|q| {
                    if q.version == QUIC_VERSION_2 {
                        "QUIC v2 Initial"
                    } else {
                        "QUIC v1 Initial"
                    }
                });
                let base_label = match (quic_prefix, app_label) {
                    (Some(qp), Some(app)) => format!("{qp} -> {app}"),
                    (Some(qp), None) => qp.to_string(),
                    (None, Some(app)) => app,
                    (None, None) => format!("UDP {}->{}", u.src_port, u.dst_port),
                };
                let detail = if let Some(q) = &analysis.quic {
                    format!(
                        "dcid={} pn={} crypto={}B len={}",
                        q.dcid_hex, q.packet_number, q.crypto_bytes_len, u.length
                    )
                } else {
                    format!(
                        "len={} payload={}B",
                        u.length,
                        analysis.decoded.payload.len()
                    )
                };
                (base_label, detail, is_anomaly)
            }
            Some(TransportInfo::Icmp) => (
                "ICMP".to_string(),
                format!("payload={}B", analysis.decoded.payload.len()),
                is_anomaly,
            ),
            _ => (
                "RAW".to_string(),
                format!("len={}", analysis.decoded.raw_len),
                is_anomaly,
            ),
        }
    }

    pub fn observe(&mut self, analysis: &PacketAnalysis, attributor: &dyn ProcessAttributor) {
        // Observe all packets (including ARP!) in global NetworkTopology BEFORE Ip-only tracking
        let existing_flow = match (&analysis.decoded.network, &analysis.decoded.transport) {
            (
                Some(NetworkInfo::Ip {
                    src_ip,
                    dst_ip,
                    proto,
                    ..
                }),
                tr,
            ) => {
                let (sp, dp) = match tr {
                    Some(TransportInfo::Tcp(t)) => (t.src_port, t.dst_port),
                    Some(TransportInfo::Udp(u)) => (u.src_port, u.dst_port),
                    _ => (0, 0),
                };
                let (proto_code, _, _) = Self::proto_code_and_label(*proto);
                let sk = SessionKey::new(*src_ip, sp, *dst_ip, dp, proto_code);
                self.tracked_flows
                    .get(&sk)
                    .map(|f| (f.client_ip, f.client_port, f.server_ip, f.server_port))
            }
            _ => None,
        };
        self.topology.observe(analysis, existing_flow);

        if let Some(NetworkInfo::Ip {
            src_ip,
            dst_ip,
            proto,
            ttl,
            ..
        }) = &analysis.decoded.network
        {
            let (src_port, dst_port) = match &analysis.decoded.transport {
                Some(TransportInfo::Tcp(t)) => (t.src_port, t.dst_port),
                Some(TransportInfo::Udp(u)) => (u.src_port, u.dst_port),
                _ => (0, 0),
            };

            let counters = self
                .flow_counters
                .get_or_insert_with((*src_ip, *dst_ip, dst_port), || (0, 0));
            counters.0 = counters.0.saturating_add(1);
            counters.1 = counters
                .1
                .saturating_add(u64::from(analysis.decoded.raw_len));

            let (proto_code, proto_label, attr_proto) = Self::proto_code_and_label(*proto);
            let session_key = SessionKey::new(*src_ip, src_port, *dst_ip, dst_port, proto_code);
            let ts_ns = analysis.decoded.timestamp_ns;

            let existing_dir = self
                .tracked_flows
                .get(&session_key)
                .map(|f| (f.client_ip, f.client_port, f.server_ip, f.server_port));
            let oriented = orient_flow_endpoints(
                *src_ip,
                src_port,
                *dst_ip,
                dst_port,
                analysis,
                existing_dir,
                self.topology.local_ips(),
            );
            let init_c_ip = oriented.initiator_ip;
            let init_c_port = oriented.initiator_port;
            let init_s_ip = oriented.responder_ip;
            let init_s_port = oriented.responder_port;

            let (
                direction,
                flow_client_ip,
                flow_client_port,
                flow_server_ip,
                flow_server_port,
                flow_packets,
                flow_proc_missing,
                flow_geo_missing,
            ) = {
                let svc_hint = iana_service_name(*proto, init_s_port).map(|s| s.to_string());
                let flow = self
                    .tracked_flows
                    .get_or_insert_with(session_key, || TrackedFlow {
                        client_ip: init_c_ip,
                        client_port: init_c_port,
                        server_ip: init_s_ip,
                        server_port: init_s_port,
                        proto: if analysis.quic.is_some() {
                            "QUIC".to_string()
                        } else {
                            proto_label.to_string()
                        },
                        packets: 0,
                        bytes: 0,
                        first_seen_ns: ts_ns,
                        last_seen_ns: ts_ns,
                        process: None,
                        sni: None,
                        ja4: None,
                        pqc_status: None,
                        rtt_ns: None,
                        srtt_ns: None,
                        rtt_jitter_ns: None,
                        retransmissions: 0,
                        duplicate_acks: 0,
                        out_of_order: 0,
                        zero_window_stalls: 0,
                        service_name: svc_hint,
                        asn_info: None,
                        country: None,
                        interface: analysis.decoded.interface.clone(),
                    });

                flow.packets = flow.packets.saturating_add(1);
                flow.bytes = flow
                    .bytes
                    .saturating_add(u64::from(analysis.decoded.raw_len));
                if analysis.quic.is_some() {
                    flow.proto = "QUIC".to_string();
                }
                if ts_ns < flow.first_seen_ns {
                    flow.first_seen_ns = ts_ns;
                }
                if ts_ns > flow.last_seen_ns {
                    flow.last_seen_ns = ts_ns;
                }
                if flow.interface.is_none() && analysis.decoded.interface.is_some() {
                    flow.interface = analysis.decoded.interface.clone();
                }

                if let Some(rtt) = analysis.tcp_health.handshake_rtt_ns {
                    flow.rtt_ns = Some(rtt);
                }
                if let Some(srtt) = analysis.tcp_health.srtt_ns {
                    flow.srtt_ns = Some(srtt);
                }
                if let Some(jitter) = analysis.tcp_health.rtt_jitter_ns {
                    flow.rtt_jitter_ns = Some(jitter);
                }
                if analysis.tcp_health.retransmission {
                    flow.retransmissions = flow.retransmissions.saturating_add(1);
                }
                if analysis.tcp_health.duplicate_ack {
                    flow.duplicate_acks = flow.duplicate_acks.saturating_add(1);
                }
                if analysis.tcp_health.out_of_order {
                    flow.out_of_order = flow.out_of_order.saturating_add(1);
                }
                if analysis.tcp_health.zero_window {
                    flow.zero_window_stalls = flow.zero_window_stalls.saturating_add(1);
                }

                let direction = if (*src_ip, src_port) == (flow.client_ip, flow.client_port) {
                    StreamDirection::ClientToServer
                } else {
                    StreamDirection::ServerToClient
                };

                (
                    direction,
                    flow.client_ip,
                    flow.client_port,
                    flow.server_ip,
                    flow.server_port,
                    flow.packets,
                    flow.process.is_none(),
                    flow.asn_info.is_none() && flow.country.is_none(),
                )
            };

            if self.enricher.is_enabled() && flow_geo_missing && flow_packets <= 2 {
                let mut info = self.enricher.lookup(flow_server_ip);
                if info.asn_info.is_none() && info.country.is_none() {
                    info = self.enricher.lookup(flow_client_ip);
                }
                if info.asn_info.is_some() || info.country.is_some() {
                    if let Some(flow) = self.tracked_flows.get_mut(&session_key) {
                        flow.asn_info = info.asn_info;
                        flow.country = info.country;
                    }
                }
            }

            if flow_proc_missing && (flow_packets <= 4 || flow_packets % 16 == 1) {
                if let Some(ap) = attr_proto {
                    let local_ips = self.topology.local_ips();
                    let strict_host_check = !local_ips.is_empty()
                        && (attributor.is_system_attributor() || self.explicit_os_hints_set);
                    let can_query = |ip: IpAddr| {
                        !is_multicast_broadcast_or_unspecified(ip)
                            && (!strict_host_check || ip.is_loopback() || local_ips.contains(&ip))
                    };
                    let client_proc = if can_query(flow_client_ip) {
                        attributor.resolve(ap, flow_client_ip, flow_client_port)
                    } else {
                        None
                    };
                    let server_proc = if client_proc.is_none() && can_query(flow_server_ip) {
                        attributor.resolve(ap, flow_server_ip, flow_server_port)
                    } else {
                        None
                    };

                    if let Some((proc_info, owner_side)) = client_proc
                        .map(|p| (p, StreamDirection::ClientToServer))
                        .or_else(|| server_proc.map(|p| (p, StreamDirection::ServerToClient)))
                    {
                        if let Some(flow) = self.tracked_flows.get_mut(&session_key) {
                            flow.process = Some(proc_info.clone());
                        }
                        let side_slot = self
                            .flow_process_side
                            .get_or_insert_with(session_key, || owner_side);
                        *side_slot = owner_side;
                        if owner_side == StreamDirection::ClientToServer {
                            let ep = (flow_client_ip, flow_server_ip, flow_server_port);
                            let slot = self
                                .process_by_endpoint
                                .get_or_insert_with(ep, || proc_info.clone());
                            *slot = proc_info;
                        }
                    }
                }
            }

            // Record path metadata (gateway MAC from outbound client packet + passive TTL hop count from inbound server packet)
            let path_meta = self
                .session_path_meta
                .get_or_insert_with(session_key, SessionPathMeta::default);
            if path_meta.interface.is_none() && analysis.decoded.interface.is_some() {
                path_meta.interface = analysis.decoded.interface.clone();
            }
            if direction == StreamDirection::ClientToServer {
                if let Some(dst_mac) = analysis.decoded.dst_mac {
                    if path_meta.observed_gateway_mac.is_none() {
                        path_meta.observed_gateway_mac = Some(format_mac_bytes(dst_mac));
                    }
                }
            } else {
                path_meta.estimated_hops = Some(estimate_hops_from_ttl(*ttl));
            }

            // Record in-order TCP reassembled payload (captured BEFORE ProtocolAnalyzer consumes buffer!)
            // or UDP datagram payload into bounded bidirectional StreamTranscript.
            let stream_bytes: &[u8] = match proto {
                L4Proto::Tcp => &analysis.reassembled_bytes,
                L4Proto::Udp => &analysis.decoded.payload,
                _ => &[],
            };
            if !stream_bytes.is_empty() {
                let transcript = self
                    .session_transcripts
                    .get_or_insert_with(session_key, StreamTranscript::default);
                transcript.append(direction, ts_ns, stream_bytes);
            }

            // Record bounded per-session temporal SwimlaneEvents
            let (swim_label, swim_detail, is_anomaly) = Self::build_swimlane_label_detail(analysis);
            let swimlane = self
                .session_swimlanes
                .get_or_insert_with(session_key, Vec::new);
            if swimlane.len() < MAX_SWIMLANE_EVENTS_PER_SESSION {
                swimlane.push(SwimlaneEvent {
                    packet_index: analysis.decoded.index,
                    timestamp_ns: ts_ns,
                    direction,
                    label: swim_label,
                    detail: swim_detail,
                    is_anomaly,
                });
            }

            let mut tls_update: Option<TlsFlowAudit> = None;
            for ev in &analysis.app_events {
                match ev {
                    AppEvent::Dns(dns) => {
                        self.record_dns_answers(dns);
                    }
                    AppEvent::TlsHandshake { audit, .. } => {
                        let key = (
                            audit.flow_c2s.src_ip,
                            audit.flow_c2s.dst_ip,
                            audit.flow_c2s.dst_port,
                        );
                        let slot = self
                            .tls_by_endpoints
                            .get_or_insert_with(key, || audit.as_ref().clone());
                        *slot = audit.as_ref().clone();
                        tls_update = Some(audit.as_ref().clone());
                    }
                    _ => {}
                }
            }

            if let Some(audit) = tls_update {
                let tls_key = SessionKey::from_flow(audit.flow_c2s, proto_code);
                if let Some(tf) = self.tracked_flows.get(&tls_key).cloned() {
                    let mut updated = tf;
                    updated.client_ip = audit.flow_c2s.src_ip;
                    updated.client_port = audit.flow_c2s.src_port;
                    updated.server_ip = audit.flow_c2s.dst_ip;
                    updated.server_port = audit.flow_c2s.dst_port;
                    if let Some(sni) = audit.sni {
                        updated.sni = Some(sni);
                    }
                    if let Some(ja4) = audit.ja4 {
                        updated.ja4 = Some(ja4.ja4);
                    }
                    updated.pqc_status = Some(audit.status);
                    if updated.process.is_none() {
                        if let Some(ap) = attr_proto {
                            let local_ips = self.topology.local_ips();
                            let strict_host_check = !local_ips.is_empty()
                                && (attributor.is_system_attributor()
                                    || self.explicit_os_hints_set);
                            let can_query =
                                !is_multicast_broadcast_or_unspecified(updated.client_ip)
                                    && (!strict_host_check
                                        || updated.client_ip.is_loopback()
                                        || local_ips.contains(&updated.client_ip));
                            if can_query {
                                updated.process =
                                    attributor.resolve(ap, updated.client_ip, updated.client_port);
                                if updated.process.is_some() {
                                    let side_slot =
                                        self.flow_process_side.get_or_insert_with(tls_key, || {
                                            StreamDirection::ClientToServer
                                        });
                                    *side_slot = StreamDirection::ClientToServer;
                                }
                            }
                        }
                    }
                    let slot = self
                        .tracked_flows
                        .get_or_insert_with(tls_key, || updated.clone());
                    *slot = updated;
                }
            }

            // Sync enriched process / SNI / ASN / Geo / PQC metadata into global NetworkTopology
            let dns_fallback = self.dns_ip_to_domain.get(&flow_server_ip).cloned();
            let proc_side = self.flow_process_side.get(&session_key).copied();
            if let Some(tf) = self.tracked_flows.get(&session_key) {
                let sni_ref = tf.sni.as_deref().or(dns_fallback.as_deref());
                let (client_process, server_process) = match proc_side {
                    Some(StreamDirection::ServerToClient) => (None, tf.process.as_ref()),
                    _ => (tf.process.as_ref(), None),
                };
                self.topology.enrich_flow_meta(FlowMetaUpdate {
                    client_ip: tf.client_ip,
                    server_ip: tf.server_ip,
                    client_process,
                    server_process,
                    sni: sni_ref,
                    asn_info: tf.asn_info.as_deref(),
                    country: tf.country.as_deref(),
                    pqc_status: tf.pqc_status,
                });
            }
        }
    }

    fn record_dns_answers(&mut self, dns: &DnsMessage) {
        let mut reverse_cname: HashMap<String, String> = HashMap::new();
        for ans in &dns.answers {
            if let DnsRdata::Cname(target) = &ans.rdata {
                let owner = ans.name.trim_end_matches('.');
                let tgt_lower = target.trim_end_matches('.').to_ascii_lowercase();
                if !owner.is_empty() && !tgt_lower.is_empty() {
                    reverse_cname.insert(tgt_lower, owner.to_string());
                }
            }
        }

        let resolve_alias = |raw_name: &str| -> String {
            let mut cur = raw_name.trim_end_matches('.').to_string();
            for _ in 0..8 {
                let key = cur.to_ascii_lowercase();
                if let Some(parent) = reverse_cname.get(&key) {
                    if parent.eq_ignore_ascii_case(&cur) {
                        break;
                    }
                    cur = parent.clone();
                } else {
                    break;
                }
            }
            cur
        };

        for ans in &dns.answers {
            match ans.rdata {
                DnsRdata::A(v4) => {
                    let domain = resolve_alias(&ans.name);
                    if !domain.is_empty() {
                        let slot = self
                            .dns_ip_to_domain
                            .get_or_insert_with(IpAddr::V4(v4), || domain.clone());
                        *slot = domain;
                    }
                }
                DnsRdata::Aaaa(v6) => {
                    let domain = resolve_alias(&ans.name);
                    if !domain.is_empty() {
                        let slot = self
                            .dns_ip_to_domain
                            .get_or_insert_with(IpAddr::V6(v6), || domain.clone());
                        *slot = domain;
                    }
                }
                _ => {}
            }
        }
    }

    pub fn record_beacon(&mut self, eval: &BeaconEvaluation) {
        let key = (eval.tuple.src_ip, eval.tuple.dst_ip, eval.tuple.dst_port);
        let slot = self.beacons.get_or_insert_with(key, || eval.clone());
        *slot = eval.clone();
    }

    pub fn lookup_domain(&self, _src_ip: IpAddr, dst_ip: IpAddr) -> Option<String> {
        self.dns_ip_to_domain.get(&dst_ip).cloned()
    }

    pub fn lookup_tls_sni(&self, src_ip: IpAddr, dst_ip: IpAddr, dst_port: u16) -> Option<String> {
        self.tls_by_endpoints
            .get(&(src_ip, dst_ip, dst_port))
            .and_then(|t| t.sni.clone())
    }

    pub fn flow_count(&self) -> usize {
        self.tracked_flows.len()
    }

    pub fn top_flows(&self, limit: usize) -> Vec<TrackedFlow> {
        let mut flows: Vec<TrackedFlow> = self.tracked_flows.values().cloned().collect();
        flows.sort_by(|a, b| {
            b.bytes
                .cmp(&a.bytes)
                .then_with(|| b.packets.cmp(&a.packets))
        });
        flows.truncate(limit);
        flows
    }

    pub fn flow_trace(&self, flow: &TrackedFlow) -> UiFlowTrace {
        let code = Self::proto_label_to_code(&flow.proto);
        let sk = SessionKey::new(
            flow.client_ip,
            flow.client_port,
            flow.server_ip,
            flow.server_port,
            code,
        );
        let transcript = self
            .session_transcripts
            .get(&sk)
            .cloned()
            .unwrap_or_default();
        let swimlane = self.session_swimlanes.get(&sk).cloned().unwrap_or_default();
        let meta = self.session_path_meta.get(&sk).cloned().unwrap_or_default();
        UiFlowTrace {
            key: FlowTraceKey::from_tracked(flow),
            transcript,
            swimlane,
            observed_gateway_mac: meta.observed_gateway_mac,
            estimated_hops: meta.estimated_hops,
            interface: meta.interface.or_else(|| flow.interface.clone()),
        }
    }

    pub fn traces_for_flows(&self, flows: &[TrackedFlow]) -> Vec<UiFlowTrace> {
        flows.iter().map(|f| self.flow_trace(f)).collect()
    }

    pub fn build_storyboard(
        &self,
        active: &ActiveAlert,
        attributor: &dyn ProcessAttributor,
    ) -> IncidentStoryboard {
        let c = &active.candidate;
        let ep_key = (c.src_ip, c.dst_ip, c.dst_port);

        let tls_audit = self.tls_by_endpoints.get(&ep_key);
        let dns_domain = self
            .dns_ip_to_domain
            .get(&c.dst_ip)
            .cloned()
            .or_else(|| c.related_domain.clone())
            .or_else(|| tls_audit.and_then(|t| t.sni.clone()));

        let (flow_packets, flow_bytes) = self.flow_counters.get(&ep_key).copied().unwrap_or((0, 0));

        let process = c
            .flow_key
            .and_then(|fk| {
                self.tracked_flows
                    .get(&SessionKey::from_flow(fk, 6))
                    .or_else(|| self.tracked_flows.get(&SessionKey::from_flow(fk, 17)))
                    .and_then(|tf| tf.process.clone())
                    .or_else(|| {
                        let local_ips = self.topology.local_ips();
                        let strict_host = !local_ips.is_empty()
                            && (attributor.is_system_attributor() || self.explicit_os_hints_set);
                        let can_query = !is_multicast_broadcast_or_unspecified(fk.src_ip)
                            && (!strict_host
                                || fk.src_ip.is_loopback()
                                || local_ips.contains(&fk.src_ip));
                        if can_query {
                            attributor
                                .resolve(AttrL4Proto::Tcp, fk.src_ip, fk.src_port)
                                .or_else(|| {
                                    attributor.resolve(AttrL4Proto::Udp, fk.src_ip, fk.src_port)
                                })
                        } else {
                            None
                        }
                    })
            })
            .or_else(|| self.process_by_endpoint.get(&ep_key).cloned());

        let beacon = c.beacon_eval.as_ref().or_else(|| self.beacons.get(&ep_key));

        let mut sb = IncidentStoryboard {
            alert_id: active.alert_id,
            rule_id: c.rule_id.clone(),
            severity: c.severity,
            hit_count: active.hit_count,
            src_ip: c.src_ip,
            dst_ip: c.dst_ip,
            dst_port: c.dst_port,
            first_seen_ns: active.first_seen_ns,
            last_seen_ns: active.last_seen_ns,
            title: c.title.clone(),
            alert_summary: c.summary.clone(),
            process,
            dns_domain,
            tls_sni: tls_audit.and_then(|t| t.sni.clone()),
            tls_version: tls_audit.and_then(|t| {
                format_tls_version(t.negotiated_tls_version.or(t.client_tls_version))
            }),
            ja4: tls_audit.and_then(|t| t.ja4.as_ref().map(|j| j.ja4.clone())),
            pqc_status: tls_audit.map(|t| t.status),
            hrr_seen: tls_audit.map(|t| t.hrr_seen),
            flow_packets,
            flow_bytes,
            beacon_samples: beacon.map(|b| b.sample_count),
            beacon_avg_bytes: beacon.map(|b| b.mean_payload_bytes),
            beacon_score: beacon.map(|b| b.beacon_score),
            evidence_pcap: None,
            summary_line: String::new(),
        };
        sb.render_summary_line();
        sb
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::NoopAttributor;
    use crate::capture::LinkType;
    use crate::decode::dns::{DnsAnswer, DnsQuestion, DnsRdata, DnsRecordType};
    use crate::decode::tcp_reassembly::TcpHealthEvents;
    use crate::decode::{DecodedPacket, L4Proto, LayerOffsets, NetworkInfo, TcpFlags, TcpMeta};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_tcp_analysis(
        idx: u64,
        ts_ns: i64,
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        health: TcpHealthEvents,
    ) -> PacketAnalysis {
        PacketAnalysis {
            decoded: DecodedPacket {
                index: idx,
                raw_len: 54,
                link_type: LinkType::Ethernet,
                interface: Some("wlan0".to_string()),
                timestamp_ns: ts_ns,
                src_mac: None,
                dst_mac: None,
                vlan_ids: Vec::new(),
                network: Some(NetworkInfo::Ip {
                    src_ip: IpAddr::V4(src_ip),
                    dst_ip: IpAddr::V4(dst_ip),
                    version: 4,
                    ttl: 64,
                    proto: L4Proto::Tcp,
                }),
                transport: Some(TransportInfo::Tcp(TcpMeta {
                    src_port,
                    dst_port,
                    seq: 100,
                    ack_num: 200,
                    data_offset: 5,
                    window: 65535,
                    flags: TcpFlags {
                        ack: true,
                        ..TcpFlags::default()
                    },
                })),
                payload: Vec::new(),
                layer_offsets: LayerOffsets::default(),
            },
            tcp_health: health,
            reassembled_bytes: Vec::new(),
            quic: None,
            app_events: Vec::new(),
        }
    }

    #[test]
    fn ip_exact_dns_with_cname_never_bleeds_and_keepalive_not_anomalous() {
        let mut hub = CorrelationHub::new();
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123));
        let dns_msg = DnsMessage {
            id: 0x1234,
            is_response: true,
            opcode: 0,
            rcode: 0,
            questions: vec![DnsQuestion {
                name: "alias.example.org".to_string(),
                qtype: DnsRecordType::A,
                qclass: 1,
                span: None,
            }],
            answers: vec![
                DnsAnswer {
                    name: "alias.example.org".to_string(),
                    rtype: DnsRecordType::Cname,
                    rclass: 1,
                    ttl: 60,
                    rdata: DnsRdata::Cname("edge.cdn.example.org".to_string()),
                    span: None,
                },
                DnsAnswer {
                    name: "edge.cdn.example.org".to_string(),
                    rtype: DnsRecordType::A,
                    rclass: 1,
                    ttl: 60,
                    rdata: DnsRdata::A(Ipv4Addr::new(198, 51, 100, 55)),
                    span: None,
                },
            ],
        };
        hub.record_dns_answers(&dns_msg);

        // CNAME chain maps resolved IP to root queried alias, while unrelated IPs return None
        assert_eq!(
            hub.lookup_domain(client_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)))
                .as_deref(),
            Some("alias.example.org")
        );
        assert_eq!(
            hub.lookup_domain(client_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 29, 71))),
            None,
            "unrelated LAN IP must never inherit previous DNS resolution"
        );
        assert_eq!(
            hub.lookup_domain(
                client_ip,
                IpAddr::V6("ff02::fb".parse::<Ipv6Addr>().expect("v6"))
            ),
            None
        );

        // Swimlane label marks Keep-Alive cleanly without setting is_anomaly = true
        let ka_pkt = make_tcp_analysis(
            1,
            1_000_000_000,
            Ipv4Addr::new(192, 168, 29, 123),
            51000,
            Ipv4Addr::new(198, 51, 100, 55),
            443,
            TcpHealthEvents {
                keep_alive: true,
                ..TcpHealthEvents::default()
            },
        );
        hub.observe(&ka_pkt, &NoopAttributor);
        let (lbl, _, is_anomaly) = CorrelationHub::build_swimlane_label_detail(&ka_pkt);
        assert!(lbl.contains("KEEP-ALIVE"));
        assert!(!is_anomaly);
    }
}
