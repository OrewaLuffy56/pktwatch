use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::attribution::ProcessInfo;
use crate::config::Severity;
use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::http::HttpKind;
use crate::decode::pqc::PqcAuditStatus;
use crate::decode::{L4Proto, NetworkInfo, TransportInfo};
use crate::incident::storyboard::escape_dot_label;

pub const MAX_TOPOLOGY_NODES: usize = 256;
pub const MAX_TOPOLOGY_EDGES: usize = 512;
pub const ACTIVE_RECENT_WINDOW_NS: i64 = 10_000_000_000;
const MAX_KNOWN_FLOWS: usize = 4_096;
const MAX_MAC_CACHE: usize = 1_024;
const MAX_EDGE_PORTS: usize = 8;
const MAX_EDGE_PROTOS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrafficRole {
    Gateway,
    Source,
    Destination,
    Both,
}

impl TrafficRole {
    pub fn badge(self) -> &'static str {
        match self {
            Self::Gateway => "[GW]",
            Self::Source => "[SRC]",
            Self::Destination => "[DST]",
            Self::Both => "[BOTH]",
        }
    }
}

impl fmt::Display for TrafficRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Gateway => "Gateway",
            Self::Source => "Source",
            Self::Destination => "Destination",
            Self::Both => "Both",
        };
        write!(f, "{name}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceCategory {
    Gateway,
    LocalHost,
    MediaStreaming,
    IoT,
    Apple,
    ServerCloud,
    Workstation,
    Unknown,
}

impl DeviceCategory {
    pub const ALL: [DeviceCategory; 8] = [
        DeviceCategory::Gateway,
        DeviceCategory::LocalHost,
        DeviceCategory::MediaStreaming,
        DeviceCategory::IoT,
        DeviceCategory::Apple,
        DeviceCategory::ServerCloud,
        DeviceCategory::Workstation,
        DeviceCategory::Unknown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Gateway => "Gateway",
            Self::LocalHost => "Local Host",
            Self::MediaStreaming => "Media / Streaming",
            Self::IoT => "IoT",
            Self::Apple => "Apple",
            Self::ServerCloud => "Server / Cloud",
            Self::Workstation => "Workstation",
            Self::Unknown => "Unknown",
        }
    }
}

impl fmt::Display for DeviceCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub ip: Option<IpAddr>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub role: TrafficRole,
    pub category: DeviceCategory,
    pub label: String,
    pub process: Option<ProcessInfo>,
    pub primary_sni: Option<String>,
    pub asn_info: Option<String>,
    pub country: Option<String>,
    pub outgoing_dst_count: usize,
    pub incoming_src_count: usize,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub flow_count: usize,
    pub alert_count: u64,
    pub last_seen_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub src_id: String,
    pub dst_id: String,
    pub packets: u64,
    pub bytes: u64,
    pub protocols: Vec<String>,
    pub top_ports: Vec<u16>,
    pub top_sni: Option<String>,
    pub pqc_status: Option<PqcAuditStatus>,
    pub max_severity: Option<Severity>,
    pub last_seen_ns: i64,
    pub active_recent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTargetEntry {
    pub dst_id: String,
    pub dst_label: String,
    pub dst_category: DeviceCategory,
    pub packets: u64,
    pub bytes: u64,
    pub protocols: Vec<String>,
    pub top_ports: Vec<u16>,
    pub top_sni: Option<String>,
    pub max_severity: Option<Severity>,
    pub active_recent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapping {
    pub source_id: String,
    pub source_label: String,
    pub source_role: TrafficRole,
    pub source_category: DeviceCategory,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub destinations: Vec<SourceTargetEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkTopologySnapshot {
    pub source_count: usize,
    pub destination_count: usize,
    pub bidirectional_count: usize,
    pub gateway_count: usize,
    pub edge_count: usize,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub source_mappings: Vec<SourceMapping>,
}

impl NetworkTopologySnapshot {
    pub fn to_dot(&self) -> String {
        let mut dot = String::new();
        dot.push_str("digraph pktwatch_network {\n");
        dot.push_str("  rankdir=LR;\n");
        dot.push_str("  bgcolor=\"#1e1e2e\";\n");
        dot.push_str("  compound=true;\n");
        dot.push_str("  nodesep=0.38;\n");
        dot.push_str("  ranksep=1.1;\n");
        dot.push_str("  node [shape=box, style=\"rounded,filled\", fontname=\"monospace\", fontsize=10, fillcolor=\"#313244\", color=\"#89b4fa\", fontcolor=\"#cdd6f4\"];\n");
        dot.push_str("  edge [fontname=\"monospace\", fontsize=9, color=\"#6c7086\", fontcolor=\"#a6adc8\"];\n");

        let mut dot_ids: HashMap<&str, String> = HashMap::with_capacity(self.nodes.len());
        let mut role_map: HashMap<&str, TrafficRole> = HashMap::with_capacity(self.nodes.len());
        for (idx, n) in self.nodes.iter().enumerate() {
            dot_ids.insert(n.id.as_str(), format!("n_{idx}"));
            role_map.insert(n.id.as_str(), n.role);
        }

        let format_node_line = |node: &TopologyNode, dot_id: &str| -> String {
            let (fill, border, font_col) = match node.role {
                TrafficRole::Source => ("#1a2b3c", "#89dceb", "#cdd6f4"),
                TrafficRole::Gateway => ("#322a1b", "#f9e2af", "#f9e2af"),
                TrafficRole::Both => ("#2b223d", "#cba6f7", "#cdd6f4"),
                TrafficRole::Destination => ("#1e2740", "#89b4fa", "#cdd6f4"),
            };
            let mut lines = vec![format!("{} {}", node.role.badge(), node.id)];
            let mut detail_parts = vec![node.category.label().to_string()];
            if let Some(proc) = &node.process {
                detail_parts.push(format!("PID {} ({})", proc.pid, proc.comm));
            } else if let Some(sni) = &node.primary_sni {
                detail_parts.push(sni.clone());
            } else if let Some(vendor) = &node.vendor {
                detail_parts.push(vendor.clone());
            }
            lines.push(detail_parts.join(" | "));
            lines.push(format!(
                "TX:{} RX:{}",
                format_bytes_compact(node.tx_bytes),
                format_bytes_compact(node.rx_bytes)
            ));
            let label = lines
                .into_iter()
                .map(|l| escape_dot_label(&l))
                .collect::<Vec<_>>()
                .join("\\n");
            format!(
                "    {dot_id} [label=\"{label}\", fillcolor=\"{fill}\", color=\"{border}\", fontcolor=\"{font_col}\"];\n"
            )
        };

        let sources: Vec<&TopologyNode> = self
            .nodes
            .iter()
            .filter(|n| n.role == TrafficRole::Source)
            .collect();
        let transit: Vec<&TopologyNode> = self
            .nodes
            .iter()
            .filter(|n| matches!(n.role, TrafficRole::Gateway | TrafficRole::Both))
            .collect();
        let destinations: Vec<&TopologyNode> = self
            .nodes
            .iter()
            .filter(|n| n.role == TrafficRole::Destination)
            .collect();

        dot.push_str(&format!(
            "  subgraph cluster_sources {{\n    label=\"{}\";\n    style=\"rounded,dashed\";\n    color=\"#89dceb\";\n    fontcolor=\"#89dceb\";\n    fontname=\"monospace\";\n",
            escape_dot_label(&format!("Sources ({})", self.source_count))
        ));
        for n in &sources {
            if let Some(did) = dot_ids.get(n.id.as_str()) {
                dot.push_str(&format_node_line(n, did));
            }
        }
        dot.push_str("  }\n");

        dot.push_str(&format!(
            "  subgraph cluster_gateway {{\n    label=\"{}\";\n    style=\"rounded,dashed\";\n    color=\"#f9e2af\";\n    fontcolor=\"#f9e2af\";\n    fontname=\"monospace\";\n",
            escape_dot_label(&format!(
                "Gateway / Transit ({})",
                self.gateway_count.saturating_add(self.bidirectional_count)
            ))
        ));
        for n in &transit {
            if let Some(did) = dot_ids.get(n.id.as_str()) {
                dot.push_str(&format_node_line(n, did));
            }
        }
        dot.push_str("  }\n");

        dot.push_str(&format!(
            "  subgraph cluster_destinations {{\n    label=\"{}\";\n    style=\"rounded,dashed\";\n    color=\"#89b4fa\";\n    fontcolor=\"#89b4fa\";\n    fontname=\"monospace\";\n",
            escape_dot_label(&format!("Destinations ({})", self.destination_count))
        ));
        for n in &destinations {
            if let Some(did) = dot_ids.get(n.id.as_str()) {
                dot.push_str(&format_node_line(n, did));
            }
        }
        dot.push_str("  }\n");

        let role_rank = |r: TrafficRole| -> u8 {
            match r {
                TrafficRole::Source => 0,
                TrafficRole::Gateway | TrafficRole::Both => 1,
                TrafficRole::Destination => 2,
            }
        };

        for edge in &self.edges {
            let (Some(src_dot), Some(dst_dot)) = (
                dot_ids.get(edge.src_id.as_str()),
                dot_ids.get(edge.dst_id.as_str()),
            ) else {
                continue;
            };
            let src_rank = role_map
                .get(edge.src_id.as_str())
                .copied()
                .map_or(0, role_rank);
            let dst_rank = role_map
                .get(edge.dst_id.as_str())
                .copied()
                .map_or(2, role_rank);
            let is_return_edge = src_rank > dst_rank
                || (src_rank == dst_rank && edge.src_id.as_str() > edge.dst_id.as_str());

            let proto_str = if edge.protocols.is_empty() {
                "IP".to_string()
            } else {
                edge.protocols.join("/")
            };
            let port_str = edge
                .top_ports
                .first()
                .map(|p| format!(":{p}"))
                .unwrap_or_default();
            let sni_str = edge
                .top_sni
                .as_deref()
                .map(|s| format!(" ({s})"))
                .unwrap_or_default();
            let raw_lbl = format!(
                "{proto_str}{port_str}{sni_str}\\n{} pkts / {}",
                edge.packets,
                format_bytes_compact(edge.bytes)
            );
            let escaped_lbl = raw_lbl
                .split("\\n")
                .map(escape_dot_label)
                .collect::<Vec<_>>()
                .join("\\n");

            let color = match edge.max_severity {
                Some(Severity::Critical) => "#f38ba8",
                Some(Severity::Warn) => "#f9e2af",
                _ => match edge.pqc_status {
                    Some(PqcAuditStatus::PqcProtected) => "#a6e3a1",
                    Some(PqcAuditStatus::PqcDowngrade) => "#fab387",
                    Some(PqcAuditStatus::ObsoleteDraftPqc) => "#f38ba8",
                    _ if edge.active_recent => "#89dceb",
                    _ => "#6c7086",
                },
            };

            let mut attrs = vec![
                format!("label=\"{escaped_lbl}\""),
                format!("color=\"{color}\""),
            ];
            if is_return_edge {
                attrs.push("constraint=false".to_string());
                attrs.push("style=\"dashed\"".to_string());
            } else if edge.active_recent {
                attrs.push("penwidth=1.8".to_string());
            }
            dot.push_str(&format!(
                "  {src_dot} -> {dst_dot} [{}];\n",
                attrs.join(", ")
            ));
        }

        dot.push_str("}\n");
        dot
    }
}

fn format_bytes_compact(bytes: u64) -> String {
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

pub fn format_mac(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

pub fn is_unicast_mac(mac: [u8; 6]) -> bool {
    let [first, ..] = mac;
    mac != [0u8; 6] && mac != [0xffu8; 6] && (first & 0x01) == 0
}

/// Passive OUI lookup across Apple, Google, Samsung, Espressif, Raspberry Pi, Intel, TP-Link, and Cisco.
pub fn lookup_oui_vendor(mac: [u8; 6]) -> Option<&'static str> {
    let [b0, b1, b2, ..] = mac;
    match [b0, b1, b2] {
        // Apple
        [0x00, 0x03, 0x93]
        | [0x00, 0x0a, 0x95]
        | [0x00, 0x1b, 0x63]
        | [0x00, 0x1e, 0xc2]
        | [0x00, 0x25, 0x00]
        | [0x28, 0xcf, 0xe9]
        | [0x3c, 0x07, 0x54]
        | [0xa4, 0x83, 0xe7]
        | [0xac, 0xbc, 0x32]
        | [0xbc, 0x52, 0xb7]
        | [0xd0, 0x03, 0x4b]
        | [0xf0, 0x18, 0x98]
        | [0xf4, 0x5c, 0x89] => Some("Apple"),
        // Google
        [0x00, 0x1a, 0x11]
        | [0x3c, 0x5a, 0xb4]
        | [0x54, 0x60, 0x09]
        | [0x94, 0xeb, 0x2c]
        | [0xa4, 0x77, 0x33]
        | [0xd8, 0xeb, 0x46]
        | [0xf4, 0xf5, 0xd8]
        | [0xf4, 0xf5, 0xe8] => Some("Google"),
        // Samsung
        [0x00, 0x12, 0xfb]
        | [0x00, 0x15, 0x99]
        | [0x00, 0x16, 0x32]
        | [0x00, 0x1d, 0x25]
        | [0x00, 0x24, 0x54]
        | [0x34, 0x23, 0xba]
        | [0x50, 0xcc, 0xf8]
        | [0x78, 0x47, 0x1d]
        | [0x84, 0x25, 0xdb]
        | [0xb4, 0xef, 0x39]
        | [0xcc, 0x07, 0xab] => Some("Samsung"),
        // Espressif
        [0x18, 0xfe, 0x34]
        | [0x24, 0x0a, 0xc4]
        | [0x24, 0x6f, 0x28]
        | [0x2c, 0x3a, 0xe8]
        | [0x30, 0xae, 0xa4]
        | [0x3c, 0x71, 0xbf]
        | [0x40, 0xf5, 0x20]
        | [0x5c, 0xcf, 0x7f]
        | [0x84, 0xcc, 0xa8]
        | [0xa4, 0xcf, 0x12]
        | [0xbc, 0xdd, 0xc2]
        | [0xcc, 0x50, 0xe3]
        | [0xec, 0xfa, 0xbc] => Some("Espressif"),
        // Raspberry Pi
        [0x28, 0xcd, 0xc1]
        | [0xb8, 0x27, 0xeb]
        | [0xd8, 0x3a, 0xdd]
        | [0xdc, 0xa6, 0x32]
        | [0xe4, 0x5f, 0x01] => Some("Raspberry Pi"),
        // Intel
        [0x00, 0x02, 0xb3]
        | [0x00, 0x13, 0x02]
        | [0x00, 0x1b, 0x21]
        | [0x00, 0x1e, 0x64]
        | [0x00, 0x21, 0x6a]
        | [0x00, 0x24, 0xd7]
        | [0x34, 0x13, 0xe8]
        | [0x48, 0x51, 0xb7]
        | [0x68, 0x05, 0xca]
        | [0x80, 0x86, 0xf2]
        | [0x94, 0x65, 0x9c]
        | [0xa4, 0x34, 0xd9]
        | [0xdc, 0x53, 0x60]
        | [0xf8, 0x63, 0x3f] => Some("Intel"),
        // TP-Link
        [0x00, 0x1d, 0x0f]
        | [0x14, 0xcc, 0x20]
        | [0x18, 0xa6, 0xf7]
        | [0x50, 0xc7, 0xbf]
        | [0x54, 0xaf, 0x97]
        | [0x60, 0xe3, 0x27]
        | [0x74, 0xda, 0x88]
        | [0x98, 0xda, 0xc4]
        | [0xb0, 0x4e, 0x26]
        | [0xc0, 0x25, 0xe9]
        | [0xd8, 0x0d, 0x17]
        | [0xec, 0x08, 0x6b]
        | [0xf4, 0xf2, 0x6d] => Some("TP-Link"),
        // Cisco
        [0x00, 0x00, 0x0c]
        | [0x00, 0x01, 0x42]
        | [0x00, 0x0b, 0xbe]
        | [0x00, 0x1b, 0xd5]
        | [0x00, 0x24, 0x97]
        | [0x00, 0x40, 0x96]
        | [0x00, 0xd0, 0xba]
        | [0x34, 0x6f, 0x90]
        | [0x58, 0xac, 0x78]
        | [0x68, 0xbd, 0xab]
        | [0x70, 0xca, 0x9b]
        | [0xc0, 0x62, 0x6b]
        | [0xf4, 0xcf, 0xe2] => Some("Cisco"),
        _ => None,
    }
}

pub fn is_multicast_or_broadcast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_multicast() || v4.is_broadcast(),
            None => v6.is_multicast(),
        },
    }
}

pub fn is_unattributable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
            None => v6.is_unspecified() || v6.is_multicast(),
        },
    }
}

pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (b & 0xC0) == 64;
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let s0 = segs.first().copied().unwrap_or(0);
            let is_ula = (s0 & 0xfe00) == 0xfc00;
            let is_ll = (s0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || is_ula || is_ll
        }
    }
}

pub fn is_global_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_local_or_private_ip(ip) && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => !is_local_or_private_ip(ip) && !v6.is_multicast(),
    }
}

pub fn is_known_service_port(port: u16) -> bool {
    port > 0
        && (port < 1024
            || matches!(
                port,
                1883 | 1900
                    | 3000
                    | 3306
                    | 3478
                    | 5060
                    | 5061
                    | 5228
                    | 5353
                    | 5432
                    | 5672
                    | 5900
                    | 6379
                    | 6443
                    | 7000
                    | 8000
                    | 8008
                    | 8009
                    | 8080
                    | 8443
                    | 8883
                    | 9000
                    | 9090
                    | 9092
                    | 9200
                    | 27017
                    | 32400
            ))
}

fn is_ephemeral_against(candidate: u16, service_port: u16) -> bool {
    !is_known_service_port(candidate)
        && (candidate >= 32768 || (candidate >= 1024 && candidate > service_port))
}

fn is_media_port(port: u16) -> bool {
    matches!(port, 554 | 1900 | 5353 | 7000 | 8008 | 8009 | 32400)
}

fn is_iot_port(port: u16) -> bool {
    matches!(port, 1883 | 8883)
}

fn is_streaming_sni(sni_or_domain: &str) -> bool {
    let lower = sni_or_domain.to_ascii_lowercase();
    [
        "youtube",
        "netflix",
        "spotify",
        "twitch",
        "chromecast",
        "googlevideo",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowOrientation {
    pub initiator_ip: IpAddr,
    pub initiator_port: u16,
    pub responder_ip: IpAddr,
    pub responder_port: u16,
}

/// Deterministic 4-level flow initiation orientation:
/// 1. Explicit handshake/query signal (`SYN` without `ACK`, `!DNS response`, QUIC Initial client,
///    HTTP Request/Response, TLS ClientHello/ServerHello, or existing flow direction).
/// 2. Known service port (`< 1024` or common app/media port) vs ephemeral port (`>= 32768` or higher).
/// 3. Local/private IP vs public IP (`private -> public`).
/// 4. Fallback to first-seen packet direction.
#[allow(clippy::too_many_arguments)]
pub fn orient_flow_endpoints(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    analysis: &PacketAnalysis,
    existing_direction: Option<(IpAddr, u16, IpAddr, u16)>,
    local_ips: &HashSet<IpAddr>,
) -> FlowOrientation {
    let forward = FlowOrientation {
        initiator_ip: src_ip,
        initiator_port: src_port,
        responder_ip: dst_ip,
        responder_port: dst_port,
    };
    let reverse = FlowOrientation {
        initiator_ip: dst_ip,
        initiator_port: dst_port,
        responder_ip: src_ip,
        responder_port: src_port,
    };

    // 0. Multicast/broadcast addresses are always responders (prevents mDNS/SSDP replies flipping)
    let src_mcast = is_multicast_or_broadcast_ip(src_ip);
    let dst_mcast = is_multicast_or_broadcast_ip(dst_ip);
    if dst_mcast && !src_mcast {
        return forward;
    }
    if src_mcast && !dst_mcast {
        return reverse;
    }

    // 1a. Explicit TCP SYN / SYN-ACK handshake signals
    if let Some(TransportInfo::Tcp(t)) = &analysis.decoded.transport {
        if t.flags.is_syn_only() {
            return forward;
        }
        if t.flags.is_syn_ack() {
            return reverse;
        }
    }

    // 1b. Explicit L7 initiation signals (DNS query/response, QUIC Initial client, TLS Hello, HTTP)
    if analysis.quic.is_some() {
        return forward;
    }
    for ev in &analysis.app_events {
        match ev {
            AppEvent::Dns(dns) => {
                return if dns.is_response { reverse } else { forward };
            }
            AppEvent::TlsHandshake {
                client_hello,
                server_hello,
                ..
            } => {
                if client_hello.is_some() {
                    return forward;
                }
                if server_hello.is_some() {
                    return reverse;
                }
            }
            AppEvent::Http { message, .. } => {
                return match message.kind {
                    HttpKind::Request { .. } => forward,
                    HttpKind::Response { .. } => reverse,
                };
            }
            AppEvent::FtpCredential { .. } => return forward,
        }
    }

    // 1c. Existing remembered / TrackedFlow orientation (prevents flipping on replies!)
    if let Some((c_ip, c_p, s_ip, s_p)) = existing_direction {
        return FlowOrientation {
            initiator_ip: c_ip,
            initiator_port: c_p,
            responder_ip: s_ip,
            responder_port: s_p,
        };
    }

    // 2. Service-port vs ephemeral-port orientation
    let src_svc = is_known_service_port(src_port);
    let dst_svc = is_known_service_port(dst_port);
    if src_svc && is_ephemeral_against(dst_port, src_port) {
        return reverse;
    }
    if dst_svc && is_ephemeral_against(src_port, dst_port) {
        return forward;
    }

    // 3. Local/private IP vs public IP
    let src_local = is_local_or_private_ip(src_ip) || local_ips.contains(&src_ip);
    let dst_local = is_local_or_private_ip(dst_ip) || local_ips.contains(&dst_ip);
    let src_pub = is_global_public_ip(src_ip);
    let dst_pub = is_global_public_ip(dst_ip);
    if src_local && dst_pub {
        return forward;
    }
    if dst_local && src_pub {
        return reverse;
    }

    // 4. Fallback to first-seen direction
    forward
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TopoFlowKey {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
    proto_code: u8,
}

impl TopoFlowKey {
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
}

#[derive(Debug, Clone)]
struct NodeRecord {
    id: String,
    ip: Option<IpAddr>,
    mac: Option<[u8; 6]>,
    vendor: Option<&'static str>,
    is_gateway: bool,
    is_local_host: bool,
    l3_initiated: bool,
    l3_responded: bool,
    has_media_signal: bool,
    has_iot_signal: bool,
    has_server_signal: bool,
    process: Option<ProcessInfo>,
    primary_sni: Option<String>,
    asn_info: Option<String>,
    country: Option<String>,
    tx_bytes: u64,
    rx_bytes: u64,
    flow_count: usize,
    alert_count: u64,
    last_seen_ns: i64,
    seq: u64,
}

impl NodeRecord {
    fn new(id: String, ip: Option<IpAddr>, ts_ns: i64, seq: u64) -> Self {
        let is_local_host = ip.is_some_and(|addr| addr.is_loopback());
        let has_server_signal = ip.is_some_and(is_global_public_ip);
        Self {
            id,
            ip,
            mac: None,
            vendor: None,
            is_gateway: false,
            is_local_host,
            l3_initiated: false,
            l3_responded: false,
            has_media_signal: false,
            has_iot_signal: false,
            has_server_signal,
            process: None,
            primary_sni: None,
            asn_info: None,
            country: None,
            tx_bytes: 0,
            rx_bytes: 0,
            flow_count: 0,
            alert_count: 0,
            last_seen_ns: ts_ns,
            seq,
        }
    }

    fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = Some(mac);
        if let Some(v) = lookup_oui_vendor(mac) {
            self.vendor = Some(v);
            if v == "Cisco" {
                self.has_server_signal = true;
            }
        }
    }

    fn clear_mac_if_eq(&mut self, mac: [u8; 6]) {
        if self.mac == Some(mac) {
            self.mac = None;
            self.vendor = None;
        }
    }

    fn role(&self) -> TrafficRole {
        if self.is_gateway {
            TrafficRole::Gateway
        } else if self.l3_initiated && self.l3_responded {
            TrafficRole::Both
        } else if self.l3_initiated {
            TrafficRole::Source
        } else {
            // Non-gateway node only observed as L3/L4 responder or ARP-only node
            TrafficRole::Destination
        }
    }

    fn category(&self) -> DeviceCategory {
        if self.is_gateway {
            DeviceCategory::Gateway
        } else if self.is_local_host || self.process.is_some() {
            DeviceCategory::LocalHost
        } else if self.has_media_signal {
            DeviceCategory::MediaStreaming
        } else if self.has_iot_signal
            || matches!(
                self.vendor,
                Some("Espressif" | "Raspberry Pi" | "TP-Link" | "Google" | "Samsung")
            )
        {
            DeviceCategory::IoT
        } else if self.vendor == Some("Apple") {
            DeviceCategory::Apple
        } else if self.has_server_signal || self.asn_info.is_some() || self.vendor == Some("Cisco")
        {
            DeviceCategory::ServerCloud
        } else if self.vendor == Some("Intel") {
            DeviceCategory::Workstation
        } else {
            DeviceCategory::Unknown
        }
    }

    fn display_label(&self) -> String {
        if let Some(proc) = &self.process {
            return format!("{} ({})", proc.comm, proc.pid);
        }
        if let Some(sni) = &self.primary_sni {
            return sni.clone();
        }
        if let Some(v) = self.vendor {
            return format!("{v} {}", self.id);
        }
        self.id.clone()
    }
}

#[derive(Debug, Clone)]
struct EdgeRecord {
    src_id: String,
    dst_id: String,
    packets: u64,
    bytes: u64,
    has_l3_traffic: bool,
    protocols: BTreeSet<String>,
    port_hits: BTreeMap<u16, u64>,
    top_sni: Option<String>,
    pqc_status: Option<PqcAuditStatus>,
    max_severity: Option<Severity>,
    last_seen_ns: i64,
    seq: u64,
}

impl EdgeRecord {
    fn new(src_id: String, dst_id: String, ts_ns: i64, seq: u64) -> Self {
        Self {
            src_id,
            dst_id,
            packets: 0,
            bytes: 0,
            has_l3_traffic: false,
            protocols: BTreeSet::new(),
            port_hits: BTreeMap::new(),
            top_sni: None,
            pqc_status: None,
            max_severity: None,
            last_seen_ns: ts_ns,
            seq,
        }
    }

    fn add_proto(&mut self, proto: &str) {
        if self.protocols.contains(proto) || self.protocols.len() < MAX_EDGE_PROTOS {
            self.protocols.insert(proto.to_string());
        }
    }

    fn record_port(&mut self, port: u16) {
        if port == 0 {
            return;
        }
        if let Some(cnt) = self.port_hits.get_mut(&port) {
            *cnt = cnt.saturating_add(1);
        } else if self.port_hits.len() < MAX_EDGE_PORTS {
            self.port_hits.insert(port, 1);
        }
    }

    fn top_ports_vec(&self) -> Vec<u16> {
        let mut pairs: Vec<(u16, u64)> = self.port_hits.iter().map(|(&p, &c)| (p, c)).collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        pairs.into_iter().take(4).map(|(p, _)| p).collect()
    }
}

pub struct NetworkTopology {
    nodes: HashMap<String, NodeRecord>,
    edges: HashMap<(String, String), EdgeRecord>,
    known_flows: HashMap<TopoFlowKey, (FlowOrientation, u64)>,
    routed_gateway_macs: HashMap<[u8; 6], u64>,
    arp_mac_to_ip: HashMap<[u8; 6], (Ipv4Addr, u64)>,
    os_default_gateway: Option<IpAddr>,
    local_interface_ips: HashSet<IpAddr>,
    max_observed_ts_ns: i64,
    next_seq: u64,
}

impl Default for NetworkTopology {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FlowMetaUpdate<'a> {
    pub client_ip: IpAddr,
    pub server_ip: IpAddr,
    pub client_process: Option<&'a ProcessInfo>,
    pub server_process: Option<&'a ProcessInfo>,
    pub sni: Option<&'a str>,
    pub asn_info: Option<&'a str>,
    pub country: Option<&'a str>,
    pub pqc_status: Option<PqcAuditStatus>,
}

impl NetworkTopology {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            edges: HashMap::new(),
            known_flows: HashMap::new(),
            routed_gateway_macs: HashMap::new(),
            arp_mac_to_ip: HashMap::new(),
            os_default_gateway: None,
            local_interface_ips: HashSet::new(),
            max_observed_ts_ns: 0,
            next_seq: 1,
        }
    }

    pub fn enable_live_os_hints(&mut self) {
        self.os_default_gateway = detect_live_default_gateway_ip();
        self.local_interface_ips = detect_live_local_ips();
    }

    pub fn set_os_hints(
        &mut self,
        default_gateway: Option<IpAddr>,
        local_ips: impl IntoIterator<Item = IpAddr>,
    ) {
        self.os_default_gateway = default_gateway;
        self.local_interface_ips = local_ips.into_iter().collect();
        if let Some(gw) = self.os_default_gateway {
            if let Some(node) = self.nodes.get_mut(&gw.to_string()) {
                node.is_gateway = true;
            }
        }
        for lip in &self.local_interface_ips {
            if let Some(node) = self.nodes.get_mut(&lip.to_string()) {
                node.is_local_host = true;
            }
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn local_ips(&self) -> &HashSet<IpAddr> {
        &self.local_interface_ips
    }

    fn bump_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        s
    }

    fn ensure_node(&mut self, id: &str, ip: Option<IpAddr>, ts_ns: i64) -> &mut NodeRecord {
        let seq = self.bump_seq();
        if !self.nodes.contains_key(id) && self.nodes.len() >= MAX_TOPOLOGY_NODES {
            self.evict_one_node();
        }
        let is_os_gw = ip.is_some() && ip == self.os_default_gateway;
        let is_os_local = ip.is_some_and(|addr| self.local_interface_ips.contains(&addr));

        let entry = self.nodes.entry(id.to_string()).or_insert_with(|| {
            let mut rec = NodeRecord::new(id.to_string(), ip, ts_ns, seq);
            rec.is_gateway = is_os_gw;
            if is_os_local {
                rec.is_local_host = true;
            }
            rec
        });
        entry.last_seen_ns = entry.last_seen_ns.max(ts_ns);
        entry.seq = seq;
        if is_os_gw {
            entry.is_gateway = true;
        }
        if is_os_local {
            entry.is_local_host = true;
        }
        entry
    }

    fn evict_one_node(&mut self) {
        let victim = self
            .nodes
            .iter()
            .min_by(|(id_a, a), (id_b, b)| {
                (a.is_gateway, a.last_seen_ns, a.seq, id_a.as_str()).cmp(&(
                    b.is_gateway,
                    b.last_seen_ns,
                    b.seq,
                    id_b.as_str(),
                ))
            })
            .map(|(id, _)| id.clone());

        if let Some(evicted_id) = victim {
            self.nodes.remove(&evicted_id);
            self.edges
                .retain(|(s, d), _| s != &evicted_id && d != &evicted_id);
        }
    }

    fn ensure_edge(&mut self, src_id: &str, dst_id: &str, ts_ns: i64) -> &mut EdgeRecord {
        let seq = self.bump_seq();
        let key = (src_id.to_string(), dst_id.to_string());
        if !self.edges.contains_key(&key) && self.edges.len() >= MAX_TOPOLOGY_EDGES {
            self.evict_one_edge();
        }
        let entry = self
            .edges
            .entry(key)
            .or_insert_with(|| EdgeRecord::new(src_id.to_string(), dst_id.to_string(), ts_ns, seq));
        entry.last_seen_ns = entry.last_seen_ns.max(ts_ns);
        entry.seq = seq;
        entry
    }

    fn evict_one_edge(&mut self) {
        let victim = self
            .edges
            .iter()
            .min_by(|(ka, a), (kb, b)| {
                (a.last_seen_ns, a.seq, ka.0.as_str(), ka.1.as_str()).cmp(&(
                    b.last_seen_ns,
                    b.seq,
                    kb.0.as_str(),
                    kb.1.as_str(),
                ))
            })
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.edges.remove(&k);
        }
    }

    fn record_routed_gateway_mac(&mut self, mac: [u8; 6]) {
        if !is_unicast_mac(mac) {
            return;
        }
        let seq = self.bump_seq();
        if !self.routed_gateway_macs.contains_key(&mac)
            && self.routed_gateway_macs.len() >= MAX_MAC_CACHE
        {
            if let Some(old) = self
                .routed_gateway_macs
                .iter()
                .min_by_key(|(m, s)| (**s, **m))
                .map(|(m, _)| *m)
            {
                self.routed_gateway_macs.remove(&old);
            }
        }
        self.routed_gateway_macs.insert(mac, seq);

        let bound_gw_ip = self.arp_mac_to_ip.get(&mac).map(|(ip, _)| *ip);
        let bound_gw_id = bound_gw_ip.map(|ip| ip.to_string());
        for (id, node) in &mut self.nodes {
            if Some(id.as_str()) == bound_gw_id.as_deref() {
                node.is_gateway = true;
            } else {
                node.clear_mac_if_eq(mac);
            }
        }
    }

    fn record_arp_binding(&mut self, mac: [u8; 6], ip: Ipv4Addr) {
        if !is_unicast_mac(mac) || ip.is_unspecified() {
            return;
        }
        let seq = self.bump_seq();
        if !self.arp_mac_to_ip.contains_key(&mac) && self.arp_mac_to_ip.len() >= MAX_MAC_CACHE {
            if let Some(old) = self
                .arp_mac_to_ip
                .iter()
                .min_by_key(|(m, (_, s))| (*s, **m))
                .map(|(m, _)| *m)
            {
                self.arp_mac_to_ip.remove(&old);
            }
        }
        self.arp_mac_to_ip.insert(mac, (ip, seq));
        if self.routed_gateway_macs.contains_key(&mac) {
            if let Some(node) = self.nodes.get_mut(&ip.to_string()) {
                node.is_gateway = true;
            }
        }
    }

    fn record_flow_key(&mut self, fk: TopoFlowKey, orientation: FlowOrientation) -> bool {
        let seq = self.bump_seq();
        if let Some(existing) = self.known_flows.get_mut(&fk) {
            existing.0 = orientation;
            existing.1 = seq;
            return false;
        }
        if self.known_flows.len() >= MAX_KNOWN_FLOWS {
            if let Some(old) = self
                .known_flows
                .iter()
                .min_by_key(|(_, (_, s))| *s)
                .map(|(k, _)| *k)
            {
                self.known_flows.remove(&old);
            }
        }
        self.known_flows.insert(fk, (orientation, seq));
        true
    }

    pub fn observe(
        &mut self,
        analysis: &PacketAnalysis,
        existing_flow: Option<(IpAddr, u16, IpAddr, u16)>,
    ) {
        let ts_ns = analysis.decoded.timestamp_ns;
        if ts_ns > self.max_observed_ts_ns {
            self.max_observed_ts_ns = ts_ns;
        }
        let pkt_bytes = u64::from(analysis.decoded.raw_len);

        match &analysis.decoded.network {
            Some(NetworkInfo::Arp(arp)) => {
                if !arp.sender_ip.is_unspecified() && is_unicast_mac(arp.sender_mac) {
                    self.record_arp_binding(arp.sender_mac, arp.sender_ip);
                }
                if arp.operation == 2
                    && !arp.target_ip.is_unspecified()
                    && is_unicast_mac(arp.target_mac)
                {
                    self.record_arp_binding(arp.target_mac, arp.target_ip);
                }

                if !arp.sender_ip.is_unspecified() {
                    let s_ip = IpAddr::V4(arp.sender_ip);
                    let s_id = s_ip.to_string();
                    let is_routed_gw = self.routed_gateway_macs.contains_key(&arp.sender_mac);
                    let s_node = self.ensure_node(&s_id, Some(s_ip), ts_ns);
                    if is_unicast_mac(arp.sender_mac) {
                        s_node.set_mac(arp.sender_mac);
                    }
                    if is_routed_gw {
                        s_node.is_gateway = true;
                    }
                    s_node.tx_bytes = s_node.tx_bytes.saturating_add(pkt_bytes);
                }

                if !arp.target_ip.is_unspecified() {
                    let t_ip = IpAddr::V4(arp.target_ip);
                    let t_id = t_ip.to_string();
                    let is_routed_gw = arp.operation == 2
                        && is_unicast_mac(arp.target_mac)
                        && self.routed_gateway_macs.contains_key(&arp.target_mac);
                    let t_node = self.ensure_node(&t_id, Some(t_ip), ts_ns);
                    if arp.operation == 2 && is_unicast_mac(arp.target_mac) {
                        t_node.set_mac(arp.target_mac);
                    }
                    if is_routed_gw {
                        t_node.is_gateway = true;
                    }
                    t_node.rx_bytes = t_node.rx_bytes.saturating_add(pkt_bytes);
                }

                if !arp.sender_ip.is_unspecified()
                    && !arp.target_ip.is_unspecified()
                    && arp.sender_ip != arp.target_ip
                {
                    let s_id = IpAddr::V4(arp.sender_ip).to_string();
                    let t_id = IpAddr::V4(arp.target_ip).to_string();
                    let edge = self.ensure_edge(&s_id, &t_id, ts_ns);
                    edge.packets = edge.packets.saturating_add(1);
                    edge.bytes = edge.bytes.saturating_add(pkt_bytes);
                    edge.add_proto("ARP");
                }
            }
            Some(NetworkInfo::Ip {
                src_ip,
                dst_ip,
                proto,
                ..
            }) => {
                // Detect routed gateway next-hop MACs across LAN <-> Public boundary
                let src_local =
                    is_local_or_private_ip(*src_ip) || self.local_interface_ips.contains(src_ip);
                let dst_local =
                    is_local_or_private_ip(*dst_ip) || self.local_interface_ips.contains(dst_ip);
                if src_local && is_global_public_ip(*dst_ip) {
                    if let Some(dm) = analysis.decoded.dst_mac {
                        self.record_routed_gateway_mac(dm);
                    }
                } else if is_global_public_ip(*src_ip) && dst_local {
                    if let Some(sm) = analysis.decoded.src_mac {
                        self.record_routed_gateway_mac(sm);
                    }
                }

                let (src_port, dst_port) = match &analysis.decoded.transport {
                    Some(TransportInfo::Tcp(t)) => (t.src_port, t.dst_port),
                    Some(TransportInfo::Udp(u)) => (u.src_port, u.dst_port),
                    _ => (0, 0),
                };

                let proto_code = match proto {
                    L4Proto::Tcp => 6,
                    L4Proto::Udp => 17,
                    L4Proto::Icmp => 1,
                    L4Proto::Other(n) => *n,
                };
                let fk = TopoFlowKey::new(*src_ip, src_port, *dst_ip, dst_port, proto_code);
                let remembered = existing_flow.or_else(|| {
                    self.known_flows.get(&fk).map(|(o, _)| {
                        (
                            o.initiator_ip,
                            o.initiator_port,
                            o.responder_ip,
                            o.responder_port,
                        )
                    })
                });

                let orientation = orient_flow_endpoints(
                    *src_ip,
                    src_port,
                    *dst_ip,
                    dst_port,
                    analysis,
                    remembered,
                    &self.local_interface_ips,
                );
                let is_new_flow = self.record_flow_key(fk, orientation);

                let mut proto_label = match proto {
                    L4Proto::Tcp => "TCP",
                    L4Proto::Udp => "UDP",
                    L4Proto::Icmp => "ICMP",
                    L4Proto::Other(_) => "IP",
                };
                if analysis.quic.is_some() {
                    proto_label = "QUIC";
                }

                let mut sni_found: Option<String> = None;
                let mut pqc_found: Option<PqcAuditStatus> = None;
                for ev in &analysis.app_events {
                    match ev {
                        AppEvent::Dns(dns) => {
                            proto_label = "DNS";
                            if let Some(q) = dns.questions.first() {
                                if sni_found.is_none() {
                                    sni_found = Some(q.name.clone());
                                }
                            }
                        }
                        AppEvent::TlsHandshake { audit, .. } => {
                            if analysis.quic.is_none() {
                                proto_label = "TLS";
                            }
                            if let Some(sni) = &audit.sni {
                                sni_found = Some(sni.clone());
                            }
                            pqc_found = Some(audit.status);
                        }
                        AppEvent::Http { message, .. } => {
                            proto_label = "HTTP";
                            if let Some(h) = &message.host {
                                if sni_found.is_none() {
                                    sni_found = Some(h.clone());
                                }
                            }
                        }
                        AppEvent::FtpCredential { .. } => {
                            proto_label = "FTP";
                        }
                    }
                }

                let init_id = orientation.initiator_ip.to_string();
                let resp_id = orientation.responder_ip.to_string();
                let media_by_port = is_media_port(orientation.responder_port);
                let iot_by_port = is_iot_port(orientation.responder_port);
                let server_by_port = is_known_service_port(orientation.responder_port)
                    && !is_media_port(orientation.responder_port)
                    && !is_iot_port(orientation.responder_port);
                let media_by_sni = sni_found.as_deref().is_some_and(is_streaming_sni);

                let is_icmp = matches!(proto, L4Proto::Icmp | L4Proto::Other(58));
                let mcast_or_bcast = is_multicast_or_broadcast_ip(orientation.responder_ip)
                    || is_multicast_or_broadcast_ip(orientation.initiator_ip)
                    || is_multicast_or_broadcast_ip(*dst_ip);

                // Safe L2 MAC Binding for src_ip (only when LAN/non-global, not multicast/bcast, AND not a gateway MAC)
                let src_mac_bind = analysis.decoded.src_mac.filter(|&mac| {
                    is_unicast_mac(mac)
                        && is_local_or_private_ip(*src_ip)
                        && !is_multicast_or_broadcast_ip(*src_ip)
                        && !self.routed_gateway_macs.contains_key(&mac)
                });
                let pkt_src_id = src_ip.to_string();
                let pkt_dst_id = dst_ip.to_string();

                // Update physical packet sender & receiver byte counters symmetrically
                {
                    let s_node = self.ensure_node(&pkt_src_id, Some(*src_ip), ts_ns);
                    s_node.tx_bytes = s_node.tx_bytes.saturating_add(pkt_bytes);
                    if let Some(mac) = src_mac_bind {
                        s_node.set_mac(mac);
                    }
                }
                {
                    let d_node = self.ensure_node(&pkt_dst_id, Some(*dst_ip), ts_ns);
                    d_node.rx_bytes = d_node.rx_bytes.saturating_add(pkt_bytes);
                }

                // Update logical initiator & responder roles and metadata
                // Never stamp remote SNI or streaming/media classification onto initiator (`SRC`) nodes!
                {
                    let init_node =
                        self.ensure_node(&init_id, Some(orientation.initiator_ip), ts_ns);
                    if !is_multicast_or_broadcast_ip(orientation.initiator_ip) {
                        init_node.l3_initiated = true;
                    }
                    if is_new_flow {
                        init_node.flow_count = init_node.flow_count.saturating_add(1);
                    }
                }
                {
                    let resp_node =
                        self.ensure_node(&resp_id, Some(orientation.responder_ip), ts_ns);
                    if !is_icmp && !mcast_or_bcast {
                        resp_node.l3_responded = true;
                    }
                    if is_new_flow {
                        resp_node.flow_count = resp_node.flow_count.saturating_add(1);
                    }
                    if media_by_port || media_by_sni {
                        resp_node.has_media_signal = true;
                    }
                    if iot_by_port {
                        resp_node.has_iot_signal = true;
                    }
                    if server_by_port {
                        resp_node.has_server_signal = true;
                    }
                    if let Some(sni) = &sni_found {
                        resp_node.primary_sni = Some(sni.clone());
                    }
                }

                // Update directed interaction edge (initiator -> responder)
                if init_id != resp_id {
                    let edge = self.ensure_edge(&init_id, &resp_id, ts_ns);
                    edge.packets = edge.packets.saturating_add(1);
                    edge.bytes = edge.bytes.saturating_add(pkt_bytes);
                    edge.has_l3_traffic = true;
                    edge.add_proto(proto_label);
                    edge.record_port(orientation.responder_port);
                    if let Some(sni) = sni_found {
                        edge.top_sni = Some(sni);
                    }
                    if let Some(pqc) = pqc_found {
                        edge.pqc_status = Some(pqc);
                    }
                }
            }
            None => {}
        }
    }

    fn is_local_attribution_eligible(&self, ip: IpAddr) -> bool {
        if is_unattributable_ip(ip) {
            return false;
        }
        if ip.is_loopback() {
            return true;
        }
        if self.local_interface_ips.is_empty() {
            !is_global_public_ip(ip)
        } else {
            self.local_interface_ips.contains(&ip)
        }
    }

    pub fn enrich_flow_meta(&mut self, meta: FlowMetaUpdate<'_>) {
        let c_id = meta.client_ip.to_string();
        let s_id = meta.server_ip.to_string();
        let c_eligible = self.is_local_attribution_eligible(meta.client_ip);
        let s_eligible = self.is_local_attribution_eligible(meta.server_ip);

        if let Some(c_node) = self.nodes.get_mut(&c_id) {
            if c_eligible {
                if let Some(proc) = meta.client_process {
                    c_node.process = Some(proc.clone());
                    c_node.is_local_host = true;
                }
            }
        }
        if let Some(s_node) = self.nodes.get_mut(&s_id) {
            if s_eligible {
                if let Some(proc) = meta.server_process {
                    s_node.process = Some(proc.clone());
                    s_node.is_local_host = true;
                }
            }
            if let Some(s) = meta.sni {
                if is_streaming_sni(s) {
                    s_node.has_media_signal = true;
                }
                s_node.primary_sni = Some(s.to_string());
            }
            if let Some(a) = meta.asn_info {
                s_node.asn_info = Some(a.to_string());
                s_node.has_server_signal = true;
            }
            if let Some(c) = meta.country {
                s_node.country = Some(c.to_string());
            }
        }
        if let Some(edge) = self.edges.get_mut(&(c_id, s_id)) {
            if let Some(s) = meta.sni {
                edge.top_sni = Some(s.to_string());
            }
            if let Some(pqc) = meta.pqc_status {
                edge.pqc_status = Some(pqc);
            }
        }
    }

    pub fn record_alert(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        severity: Severity,
        is_new: bool,
    ) {
        let s_id = src_ip.to_string();
        let d_id = dst_ip.to_string();
        if is_new {
            if !src_ip.is_unspecified() {
                if let Some(n) = self.nodes.get_mut(&s_id) {
                    n.alert_count = n.alert_count.saturating_add(1);
                }
            }
            if !dst_ip.is_unspecified() && d_id != s_id {
                if let Some(n) = self.nodes.get_mut(&d_id) {
                    n.alert_count = n.alert_count.saturating_add(1);
                }
            }
        }
        if src_ip.is_unspecified() || dst_ip.is_unspecified() {
            return;
        }
        let edge_opt = if self.edges.contains_key(&(s_id.clone(), d_id.clone())) {
            self.edges.get_mut(&(s_id, d_id))
        } else {
            self.edges.get_mut(&(d_id, s_id))
        };
        if let Some(edge) = edge_opt {
            edge.max_severity = Some(match edge.max_severity {
                Some(cur) if cur >= severity => cur,
                _ => severity,
            });
        }
    }

    pub fn snapshot(&self) -> NetworkTopologySnapshot {
        let mut out_counts: HashMap<&str, usize> = HashMap::new();
        let mut in_counts: HashMap<&str, usize> = HashMap::new();
        for (src, dst) in self.edges.keys() {
            *out_counts.entry(src.as_str()).or_insert(0) += 1;
            *in_counts.entry(dst.as_str()).or_insert(0) += 1;
        }

        let mut source_count = 0usize;
        let mut destination_count = 0usize;
        let mut bidirectional_count = 0usize;
        let mut gateway_count = 0usize;

        let mut nodes: Vec<TopologyNode> = self
            .nodes
            .values()
            .map(|rec| {
                let role = rec.role();
                match role {
                    TrafficRole::Gateway => gateway_count = gateway_count.saturating_add(1),
                    TrafficRole::Source => source_count = source_count.saturating_add(1),
                    TrafficRole::Destination => {
                        destination_count = destination_count.saturating_add(1)
                    }
                    TrafficRole::Both => {
                        bidirectional_count = bidirectional_count.saturating_add(1)
                    }
                }
                TopologyNode {
                    id: rec.id.clone(),
                    ip: rec.ip,
                    mac: rec.mac.map(format_mac),
                    vendor: rec.vendor.map(|s| s.to_string()),
                    role,
                    category: rec.category(),
                    label: rec.display_label(),
                    process: rec.process.clone(),
                    primary_sni: rec.primary_sni.clone(),
                    asn_info: rec.asn_info.clone(),
                    country: rec.country.clone(),
                    outgoing_dst_count: out_counts.get(rec.id.as_str()).copied().unwrap_or(0),
                    incoming_src_count: in_counts.get(rec.id.as_str()).copied().unwrap_or(0),
                    tx_bytes: rec.tx_bytes,
                    rx_bytes: rec.rx_bytes,
                    flow_count: rec.flow_count,
                    alert_count: rec.alert_count,
                    last_seen_ns: rec.last_seen_ns,
                }
            })
            .collect();

        let role_order = |r: TrafficRole| -> u8 {
            match r {
                TrafficRole::Gateway => 0,
                TrafficRole::Source => 1,
                TrafficRole::Both => 2,
                TrafficRole::Destination => 3,
            }
        };
        nodes.sort_by(|a, b| {
            role_order(a.role)
                .cmp(&role_order(b.role))
                .then_with(|| {
                    b.tx_bytes
                        .saturating_add(b.rx_bytes)
                        .cmp(&a.tx_bytes.saturating_add(a.rx_bytes))
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut edges: Vec<TopologyEdge> = self
            .edges
            .values()
            .map(|e| TopologyEdge {
                src_id: e.src_id.clone(),
                dst_id: e.dst_id.clone(),
                packets: e.packets,
                bytes: e.bytes,
                protocols: e.protocols.iter().cloned().collect(),
                top_ports: e.top_ports_vec(),
                top_sni: e.top_sni.clone(),
                pqc_status: e.pqc_status,
                max_severity: e.max_severity,
                last_seen_ns: e.last_seen_ns,
                active_recent: self.max_observed_ts_ns.saturating_sub(e.last_seen_ns)
                    <= ACTIVE_RECENT_WINDOW_NS,
            })
            .collect();

        edges.sort_by(|a, b| {
            b.bytes
                .cmp(&a.bytes)
                .then_with(|| b.packets.cmp(&a.packets))
                .then_with(|| a.src_id.cmp(&b.src_id))
                .then_with(|| a.dst_id.cmp(&b.dst_id))
        });

        let node_lookup: HashMap<&str, &TopologyNode> =
            nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let edge_l3_lookup: HashMap<(&str, &str), bool> = self
            .edges
            .iter()
            .map(|((s, d), e)| ((s.as_str(), d.as_str()), e.has_l3_traffic))
            .collect();

        let mut source_mappings: Vec<SourceMapping> = nodes
            .iter()
            .filter(|n| matches!(n.role, TrafficRole::Source | TrafficRole::Both))
            .map(|src| {
                let destinations: Vec<SourceTargetEntry> = edges
                    .iter()
                    .filter(|e| e.src_id == src.id)
                    .filter_map(|e| {
                        let dst_node = node_lookup.get(e.dst_id.as_str())?;
                        let has_l3 = edge_l3_lookup
                            .get(&(e.src_id.as_str(), e.dst_id.as_str()))
                            .copied()
                            .unwrap_or(true);
                        // Exclude pure L2 ARP resolution to Gateway from L3 source_mappings
                        if !has_l3 && dst_node.role == TrafficRole::Gateway {
                            return None;
                        }
                        Some(SourceTargetEntry {
                            dst_id: e.dst_id.clone(),
                            dst_label: dst_node.label.clone(),
                            dst_category: dst_node.category,
                            packets: e.packets,
                            bytes: e.bytes,
                            protocols: e.protocols.clone(),
                            top_ports: e.top_ports.clone(),
                            top_sni: e.top_sni.clone(),
                            max_severity: e.max_severity,
                            active_recent: e.active_recent,
                        })
                    })
                    .collect();

                SourceMapping {
                    source_id: src.id.clone(),
                    source_label: src.label.clone(),
                    source_role: src.role,
                    source_category: src.category,
                    total_tx_bytes: src.tx_bytes,
                    total_rx_bytes: src.rx_bytes,
                    destinations,
                }
            })
            .collect();

        source_mappings.sort_by(|a, b| {
            b.total_tx_bytes
                .saturating_add(b.total_rx_bytes)
                .cmp(&a.total_tx_bytes.saturating_add(a.total_rx_bytes))
                .then_with(|| a.source_id.cmp(&b.source_id))
        });

        NetworkTopologySnapshot {
            source_count,
            destination_count,
            bidirectional_count,
            gateway_count,
            edge_count: edges.len(),
            nodes,
            edges,
            source_mappings,
        }
    }
}

pub fn parse_proc_net_route_gateway_ip(content: &str) -> Option<IpAddr> {
    let mut best: Option<(u32, IpAddr)> = None;
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let _iface = cols.next()?;
        let dest = cols.next()?;
        let gw_hex = cols.next()?;
        let flags_str = cols.next()?;
        let _refcnt = cols.next();
        let _use = cols.next();
        let metric_str = cols.next().unwrap_or("0");
        let mask = cols.next().unwrap_or("00000000");

        if dest != "00000000" || mask != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_str, 16) else {
            continue;
        };
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let Ok(word) = u32::from_str_radix(gw_hex, 16) else {
            continue;
        };
        let ip = IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()));
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        if best.is_none_or(|(best_m, _)| metric < best_m) {
            best = Some((metric, ip));
        }
    }
    best.map(|(_, ip)| ip)
}

fn detect_live_default_gateway_ip() -> Option<IpAddr> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/net/route").ok()?;
        parse_proc_net_route_gateway_ip(&content)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(crate) fn parse_proc_fib_trie_local_ips(content: &str) -> HashSet<IpAddr> {
    let mut ips = HashSet::new();
    let mut candidate: Option<Ipv4Addr> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(ip_str) = trimmed
            .strip_prefix("|-- ")
            .or_else(|| trimmed.strip_prefix("+-- "))
        {
            candidate = ip_str.trim().parse::<Ipv4Addr>().ok();
        } else if trimmed.ends_with("/32 host LOCAL") {
            if let Some(ip) = candidate.take() {
                if !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() {
                    ips.insert(IpAddr::V4(ip));
                }
            }
        } else if !trimmed.starts_with('/') {
            candidate = None;
        }
    }
    ips
}

pub(crate) fn parse_proc_if_inet6(content: &str) -> HashSet<IpAddr> {
    let mut ips = HashSet::new();
    for line in content.lines() {
        let Some(hex) = line.split_whitespace().next() else {
            continue;
        };
        if hex.len() != 32 {
            continue;
        }
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (i, slot) in octets.iter_mut().enumerate() {
            let start = i.saturating_mul(2);
            let end = start.saturating_add(2);
            let Some(chunk) = hex.get(start..end) else {
                ok = false;
                break;
            };
            let Ok(byte) = u8::from_str_radix(chunk, 16) else {
                ok = false;
                break;
            };
            *slot = byte;
        }
        if ok {
            let v6 = std::net::Ipv6Addr::from(octets);
            if !v6.is_unspecified() && !v6.is_multicast() {
                ips.insert(IpAddr::V6(v6));
            }
        }
    }
    ips
}

pub(crate) fn detect_live_local_ips() -> HashSet<IpAddr> {
    let mut ips = HashSet::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(fib) = std::fs::read_to_string("/proc/net/fib_trie") {
            ips.extend(parse_proc_fib_trie_local_ips(&fib));
        }
        if let Ok(inet6) = std::fs::read_to_string("/proc/net/if_inet6") {
            ips.extend(parse_proc_if_inet6(&inet6));
        }
    }
    #[cfg(feature = "live-capture")]
    if crate::capture::live::ensure_npcap_ready().is_ok() {
        if let Ok(devices) = pcap::Device::list() {
            for dev in devices {
                for addr in dev.addresses {
                    ips.insert(addr.addr);
                }
            }
        }
    }
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                ips.insert(local.ip());
            }
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::{LinkType, RawPacket};
    use crate::decode::analyzer::ProtocolAnalyzer;
    use crate::decode::dissect_packet;
    use crate::decode::tcp_reassembly::ReassemblerConfig;

    #[allow(clippy::too_many_arguments)]
    fn make_eth_ipv4_tcp(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let mut tcp = Vec::with_capacity(tcp_len);
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&1u32.to_be_bytes());
        tcp.extend_from_slice(&1u32.to_be_bytes());
        tcp.push(0x50);
        tcp.push(flags);
        tcp.extend_from_slice(&65535u16.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        tcp.extend_from_slice(payload);

        let ip_len = u16::try_from(20 + tcp.len()).unwrap_or(u16::MAX);
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&ip_len.to_be_bytes());
        ip.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0]);
        ip.extend_from_slice(&src_ip.octets());
        ip.extend_from_slice(&dst_ip.octets());
        ip.extend_from_slice(&tcp);

        let mut frame = Vec::with_capacity(14 + ip.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }

    fn make_eth_arp(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        op: u16,
        sender_mac: [u8; 6],
        sender_ip: Ipv4Addr,
        target_mac: [u8; 6],
        target_ip: Ipv4Addr,
    ) -> Vec<u8> {
        let mut frame = Vec::with_capacity(42);
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0806u16.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(6);
        frame.push(4);
        frame.extend_from_slice(&op.to_be_bytes());
        frame.extend_from_slice(&sender_mac);
        frame.extend_from_slice(&sender_ip.octets());
        frame.extend_from_slice(&target_mac);
        frame.extend_from_slice(&target_ip.octets());
        frame
    }

    fn observe_bytes(
        topo: &mut NetworkTopology,
        analyzer: &mut ProtocolAnalyzer,
        idx: u64,
        ts_ns: i64,
        bytes: Vec<u8>,
    ) {
        let raw = RawPacket {
            index: idx,
            timestamp_ns: ts_ns,
            link_type: LinkType::Ethernet,
            orig_len: bytes.len() as u32,
            data: bytes,
            interface: Some("eth0".to_string()),
        };
        let dec = dissect_packet(&raw).expect("dissect");
        let analysis = analyzer.process_packet(dec);
        topo.observe(&analysis, None);
    }

    #[test]
    fn midstream_inbound_reply_and_arp_do_not_create_false_both_or_poison_mac() {
        let gw_mac = [0x00, 0x00, 0x0c, 0x11, 0x22, 0x33]; // Cisco gateway
        let lan_mac = [0xa4, 0x83, 0xe7, 0xaa, 0xbb, 0xcc]; // Apple client
        let gw_ip = Ipv4Addr::new(192, 168, 29, 1);
        let lan_ip = Ipv4Addr::new(192, 168, 29, 123);
        let srv_ip = Ipv4Addr::new(140, 82, 114, 25);

        let mut topo = NetworkTopology::new();
        let mut analyzer = ProtocolAnalyzer::new(ReassemblerConfig::default());

        // 1. Mid-stream inbound HTTPS reply packet WITHOUT SYN (140.82.114.25:443 -> 192.168.29.123:37400)
        // arrives BEFORE Gateway ARP!
        observe_bytes(
            &mut topo,
            &mut analyzer,
            1,
            1_000_000_000,
            make_eth_ipv4_tcp(gw_mac, lan_mac, srv_ip, lan_ip, 443, 37400, 0x18, b"reply"),
        );

        // 2. Gateway ARP op=1 probe to LAN host
        observe_bytes(
            &mut topo,
            &mut analyzer,
            2,
            2_000_000_000,
            make_eth_arp(gw_mac, [0xff; 6], 1, gw_mac, gw_ip, [0x00; 6], lan_ip),
        );

        let snap = topo.snapshot();
        assert_eq!(snap.source_count, 1);
        assert_eq!(snap.destination_count, 1);
        assert_eq!(snap.gateway_count, 1);
        assert_eq!(snap.bidirectional_count, 0);

        let lan_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "192.168.29.123")
            .expect("lan");
        assert_eq!(lan_node.role, TrafficRole::Source);
        assert_eq!(lan_node.rx_bytes, 59 + 42); // 59B Eth+IP+TCP reply + 42B ARP

        let srv_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "140.82.114.25")
            .expect("srv");
        assert_eq!(srv_node.role, TrafficRole::Destination);
        assert_eq!(srv_node.category, DeviceCategory::ServerCloud);
        assert!(
            srv_node.mac.is_none(),
            "public server must NEVER inherit gateway MAC"
        );

        let gw_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "192.168.29.1")
            .expect("gw");
        assert_eq!(gw_node.role, TrafficRole::Gateway);
        assert_eq!(gw_node.category, DeviceCategory::Gateway);
    }

    #[test]
    fn order_independent_gateway_promotion_works_arp_first_too() {
        let gw_mac = [0x00, 0x00, 0x0c, 0x11, 0x22, 0x33];
        let lan_mac = [0x00, 0x02, 0xb3, 0x44, 0x55, 0x66]; // Intel
        let gw_ip = Ipv4Addr::new(10, 0, 0, 1);
        let lan_ip = Ipv4Addr::new(10, 0, 0, 50);
        let srv_ip = Ipv4Addr::new(93, 184, 216, 34);

        let mut topo = NetworkTopology::new();
        let mut analyzer = ProtocolAnalyzer::new(ReassemblerConfig::default());

        // 1. Gateway ARP arrives FIRST
        observe_bytes(
            &mut topo,
            &mut analyzer,
            1,
            1_000_000_000,
            make_eth_arp(gw_mac, [0xff; 6], 1, gw_mac, gw_ip, [0; 6], lan_ip),
        );
        // 2. Outbound external IP frame arrives SECOND (dst_mac = gw_mac)
        observe_bytes(
            &mut topo,
            &mut analyzer,
            2,
            2_000_000_000,
            make_eth_ipv4_tcp(lan_mac, gw_mac, lan_ip, srv_ip, 51000, 443, 0x02, &[]),
        );

        let snap = topo.snapshot();
        let gw = snap.nodes.iter().find(|n| n.id == "10.0.0.1").expect("gw");
        assert_eq!(gw.role, TrafficRole::Gateway);
        let lan = snap
            .nodes
            .iter()
            .find(|n| n.id == "10.0.0.50")
            .expect("lan");
        assert_eq!(lan.role, TrafficRole::Source);
        assert_eq!(lan.category, DeviceCategory::Workstation);
    }

    #[test]
    fn device_category_priority_and_dot_escaping_and_bounds() {
        let mut topo = NetworkTopology::new();
        let mut analyzer = ProtocolAnalyzer::new(ReassemblerConfig::default());

        // Add 300 nodes to verify MAX_TOPOLOGY_NODES=256 and MAX_TOPOLOGY_EDGES=512 enforcement
        for i in 0..300u16 {
            let a = ((i / 250) + 1) as u8;
            let b = ((i % 250) + 1) as u8;
            let src = Ipv4Addr::new(10, 1, a, b);
            let dst = Ipv4Addr::new(93, 184, a, b);
            observe_bytes(
                &mut topo,
                &mut analyzer,
                u64::from(i) + 1,
                i64::from(i) * 1_000_000_000,
                make_eth_ipv4_tcp(
                    [0x24, 0x0a, 0xc4, 0, 0, b],
                    [0x00, 0x00, 0x0c, 0, 0, 1],
                    src,
                    dst,
                    40000 + i,
                    8009,
                    0x02,
                    &[],
                ),
            );
        }
        assert!(topo.node_count() <= MAX_TOPOLOGY_NODES);
        assert!(topo.edge_count() <= MAX_TOPOLOGY_EDGES);

        // Verify DOT escaping & clusters
        topo.enrich_flow_meta(FlowMetaUpdate {
            client_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 50)),
            server_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 2, 50)),
            client_process: None,
            server_process: None,
            sni: Some("evil\"<test>{x|y}.youtube.com"),
            asn_info: Some("AS15169 Google"),
            country: Some("US"),
            pqc_status: Some(PqcAuditStatus::PqcProtected),
        });
        let snap = topo.snapshot();
        let dot = snap.to_dot();
        assert!(dot.starts_with("digraph pktwatch_network {"));
        assert!(dot.contains("subgraph cluster_sources"));
        assert!(dot.contains("subgraph cluster_gateway"));
        assert!(dot.contains("subgraph cluster_destinations"));
        assert!(dot.contains("\\\"\\<test\\>\\{x\\|y\\}"));
    }

    fn make_eth_ipv4_udp(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = u16::try_from(8 + payload.len()).unwrap_or(8);
        let mut udp = Vec::with_capacity(usize::from(udp_len));
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);

        let ip_len = u16::try_from(20 + udp.len()).unwrap_or(u16::MAX);
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&ip_len.to_be_bytes());
        ip.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 17, 0, 0]);
        ip.extend_from_slice(&src_ip.octets());
        ip.extend_from_slice(&dst_ip.octets());
        ip.extend_from_slice(&udp);

        let mut frame = Vec::with_capacity(14 + ip.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }

    fn make_eth_icmp(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        icmp_type: u8,
    ) -> Vec<u8> {
        let icmp = [icmp_type, 0, 0, 0, 0, 1, 0, 1];
        let ip_len = u16::try_from(20 + icmp.len()).unwrap_or(28);
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&ip_len.to_be_bytes());
        ip.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 1, 0, 0]);
        ip.extend_from_slice(&src_ip.octets());
        ip.extend_from_slice(&dst_ip.octets());
        ip.extend_from_slice(&icmp);

        let mut frame = Vec::with_capacity(14 + ip.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }

    #[test]
    fn remote_sni_does_not_classify_src_and_multicast_icmp_never_promote_both_and_l2_alert_skipped()
    {
        let gw_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01];
        let lan_mac = [0xa4, 0x83, 0xe7, 0x00, 0x00, 0x01];
        let lan_ip = Ipv4Addr::new(192, 168, 29, 123);
        let yt_ip = Ipv4Addr::new(142, 250, 190, 14);
        let mcast_mdns = Ipv4Addr::new(224, 0, 0, 251);
        let other_lan = Ipv4Addr::new(192, 168, 29, 86);

        let mut topo = NetworkTopology::new();
        topo.set_os_hints(
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 29, 1))),
            [IpAddr::V4(lan_ip)],
        );
        let mut analyzer = ProtocolAnalyzer::new(ReassemblerConfig::default());

        // 1. Client talks HTTPS to YouTube + enrichment with remote streaming SNI
        observe_bytes(
            &mut topo,
            &mut analyzer,
            1,
            1_000_000_000,
            make_eth_ipv4_tcp(lan_mac, gw_mac, lan_ip, yt_ip, 51000, 443, 0x02, &[]),
        );
        topo.enrich_flow_meta(FlowMetaUpdate {
            client_ip: IpAddr::V4(lan_ip),
            server_ip: IpAddr::V4(yt_ip),
            client_process: Some(&ProcessInfo {
                pid: 4242,
                uid: 1000,
                comm: "brave".to_string(),
                exe_path: None,
                cmdline: None,
            }),
            server_process: None,
            sni: Some("rr1---sn-example.googlevideo.com"),
            asn_info: Some("AS15169 Google"),
            country: Some("US"),
            pqc_status: Some(PqcAuditStatus::PqcProtected),
        });

        // 2. Client receives mDNS/ICMP and another LAN host .86 sends mDNS to 224.0.0.251
        observe_bytes(
            &mut topo,
            &mut analyzer,
            2,
            2_000_000_000,
            make_eth_ipv4_udp(
                [0xde, 0xad, 0, 0, 0, 1],
                [0x01, 0, 0x5e, 0, 0, 0xfb],
                other_lan,
                mcast_mdns,
                5353,
                5353,
                b"\x00\x00\x84\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            ),
        );
        observe_bytes(
            &mut topo,
            &mut analyzer,
            3,
            3_000_000_000,
            make_eth_icmp(gw_mac, lan_mac, yt_ip, lan_ip, 0),
        );
        observe_bytes(
            &mut topo,
            &mut analyzer,
            4,
            4_000_000_000,
            make_eth_icmp(lan_mac, gw_mac, lan_ip, yt_ip, 8),
        );

        // 3. L2-only alert targeting 0.0.0.0 must be skipped in record_alert
        topo.record_alert(
            IpAddr::V4(other_lan),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Severity::Info,
            true,
        );

        let snap = topo.snapshot();
        assert_eq!(
            snap.bidirectional_count, 0,
            "multicast and ICMP must never promote LAN nodes into Both"
        );
        let src_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "192.168.29.123")
            .expect("lan src");
        assert_eq!(src_node.role, TrafficRole::Source);
        assert_eq!(
            src_node.primary_sni, None,
            "remote server SNI must NEVER be attached to client SRC node"
        );
        assert_eq!(src_node.category, DeviceCategory::LocalHost);
        assert!(snap.nodes.iter().all(|n| n.id != "0.0.0.0"));

        let yt_node = snap
            .nodes
            .iter()
            .find(|n| n.id == "142.250.190.14")
            .expect("yt dst");
        assert_eq!(yt_node.role, TrafficRole::Destination);
        assert_eq!(yt_node.category, DeviceCategory::MediaStreaming);
        assert_eq!(
            yt_node.primary_sni.as_deref(),
            Some("rr1---sn-example.googlevideo.com")
        );
    }
}
