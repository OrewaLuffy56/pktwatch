pub mod slicer;
pub mod storyboard;

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::attribution::{L4Proto as AttrL4Proto, ProcessAttributor, ProcessInfo};
use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::dns::DnsRdata;
use crate::decode::pqc::{PqcAuditStatus, TlsFlowAudit};
use crate::decode::tcp_reassembly::FlowKey;
use crate::decode::{L4Proto, NetworkInfo, TransportInfo};
use crate::detect::beacon::BeaconEvaluation;
use crate::detect::rules::BoundedMap;
use crate::detect::ActiveAlert;
use crate::incident::storyboard::IncidentStoryboard;

const MAX_CACHE_ENTRIES: usize = 10_000;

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
    pub retransmissions: u64,
    pub duplicate_acks: u64,
    pub out_of_order: u64,
}

pub struct CorrelationHub {
    dns_ip_to_domain: BoundedMap<IpAddr, String>,
    last_dns_by_client: BoundedMap<IpAddr, String>,
    tls_by_endpoints: BoundedMap<(IpAddr, IpAddr, u16), TlsFlowAudit>,
    flow_counters: BoundedMap<(IpAddr, IpAddr, u16), (u64, u64)>,
    beacons: BoundedMap<(IpAddr, IpAddr, u16), BeaconEvaluation>,
    tracked_flows: BoundedMap<SessionKey, TrackedFlow>,
    process_by_endpoint: BoundedMap<(IpAddr, IpAddr, u16), ProcessInfo>,
}

impl Default for CorrelationHub {
    fn default() -> Self {
        Self::new()
    }
}

impl CorrelationHub {
    pub fn new() -> Self {
        Self {
            dns_ip_to_domain: BoundedMap::new(MAX_CACHE_ENTRIES),
            last_dns_by_client: BoundedMap::new(MAX_CACHE_ENTRIES),
            tls_by_endpoints: BoundedMap::new(MAX_CACHE_ENTRIES),
            flow_counters: BoundedMap::new(MAX_CACHE_ENTRIES),
            beacons: BoundedMap::new(MAX_CACHE_ENTRIES),
            tracked_flows: BoundedMap::new(MAX_CACHE_ENTRIES),
            process_by_endpoint: BoundedMap::new(MAX_CACHE_ENTRIES),
        }
    }

    fn is_likely_server_port(port: u16) -> bool {
        port > 0 && (port < 1024 || matches!(port, 3306 | 5432 | 6379 | 8080 | 8443 | 9090))
    }

    fn proto_code_and_label(proto: L4Proto) -> (u8, &'static str, Option<AttrL4Proto>) {
        match proto {
            L4Proto::Tcp => (6, "TCP", Some(AttrL4Proto::Tcp)),
            L4Proto::Udp => (17, "UDP", Some(AttrL4Proto::Udp)),
            L4Proto::Icmp => (1, "ICMP", None),
            L4Proto::Other(n) => (n, "OTHER", None),
        }
    }

    pub fn observe(&mut self, analysis: &PacketAnalysis, attributor: &dyn ProcessAttributor) {
        if let Some(NetworkInfo::Ip {
            src_ip,
            dst_ip,
            proto,
            ..
        }) = &analysis.decoded.network
        {
            let (src_port, dst_port, is_syn_only, is_syn_ack) = match &analysis.decoded.transport {
                Some(TransportInfo::Tcp(t)) => (
                    t.src_port,
                    t.dst_port,
                    t.flags.is_syn_only(),
                    t.flags.is_syn_ack(),
                ),
                Some(TransportInfo::Udp(u)) => (u.src_port, u.dst_port, false, false),
                _ => (0, 0, false, false),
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

            let (init_c_ip, init_c_port, init_s_ip, init_s_port) = if is_syn_only {
                (*src_ip, src_port, *dst_ip, dst_port)
            } else if is_syn_ack
                || (Self::is_likely_server_port(src_port) && !Self::is_likely_server_port(dst_port))
            {
                (*dst_ip, dst_port, *src_ip, src_port)
            } else {
                (*src_ip, src_port, *dst_ip, dst_port)
            };

            let flow = self
                .tracked_flows
                .get_or_insert_with(session_key, || TrackedFlow {
                    client_ip: init_c_ip,
                    client_port: init_c_port,
                    server_ip: init_s_ip,
                    server_port: init_s_port,
                    proto: proto_label.to_string(),
                    packets: 0,
                    bytes: 0,
                    first_seen_ns: ts_ns,
                    last_seen_ns: ts_ns,
                    process: None,
                    sni: None,
                    ja4: None,
                    pqc_status: None,
                    rtt_ns: None,
                    retransmissions: 0,
                    duplicate_acks: 0,
                    out_of_order: 0,
                });

            flow.packets = flow.packets.saturating_add(1);
            flow.bytes = flow
                .bytes
                .saturating_add(u64::from(analysis.decoded.raw_len));
            if ts_ns < flow.first_seen_ns {
                flow.first_seen_ns = ts_ns;
            }
            if ts_ns > flow.last_seen_ns {
                flow.last_seen_ns = ts_ns;
            }

            if let Some(rtt) = analysis.tcp_health.handshake_rtt_ns {
                flow.rtt_ns = Some(rtt);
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

            if flow.process.is_none() && (flow.packets <= 4 || flow.packets % 16 == 1) {
                if let Some(ap) = attr_proto {
                    let resolved = attributor
                        .resolve(ap, flow.client_ip, flow.client_port)
                        .or_else(|| attributor.resolve(ap, flow.server_ip, flow.server_port));
                    if let Some(proc_info) = resolved {
                        flow.process = Some(proc_info.clone());
                        let ep = (flow.client_ip, flow.server_ip, flow.server_port);
                        let slot = self
                            .process_by_endpoint
                            .get_or_insert_with(ep, || proc_info.clone());
                        *slot = proc_info;
                    }
                }
            }

            let mut tls_update: Option<TlsFlowAudit> = None;
            for ev in &analysis.app_events {
                match ev {
                    AppEvent::Dns(dns) => {
                        if let Some(q) = dns.questions.first() {
                            if !dns.is_response {
                                let last = self
                                    .last_dns_by_client
                                    .get_or_insert_with(*src_ip, || q.name.clone());
                                *last = q.name.clone();
                            } else {
                                let last = self
                                    .last_dns_by_client
                                    .get_or_insert_with(*dst_ip, || q.name.clone());
                                *last = q.name.clone();
                            }
                        }
                        for ans in &dns.answers {
                            match ans.rdata {
                                DnsRdata::A(v4) => {
                                    let d = self
                                        .dns_ip_to_domain
                                        .get_or_insert_with(IpAddr::V4(v4), || ans.name.clone());
                                    *d = ans.name.clone();
                                }
                                DnsRdata::Aaaa(v6) => {
                                    let d = self
                                        .dns_ip_to_domain
                                        .get_or_insert_with(IpAddr::V6(v6), || ans.name.clone());
                                    *d = ans.name.clone();
                                }
                                _ => {}
                            }
                        }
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
                let tls_key = SessionKey::from_flow(audit.flow_c2s, 6);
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
                        updated.process = attributor.resolve(
                            AttrL4Proto::Tcp,
                            updated.client_ip,
                            updated.client_port,
                        );
                    }
                    let slot = self
                        .tracked_flows
                        .get_or_insert_with(tls_key, || updated.clone());
                    *slot = updated;
                }
            }
        }
    }

    pub fn record_beacon(&mut self, eval: &BeaconEvaluation) {
        let key = (eval.tuple.src_ip, eval.tuple.dst_ip, eval.tuple.dst_port);
        let slot = self.beacons.get_or_insert_with(key, || eval.clone());
        *slot = eval.clone();
    }

    pub fn lookup_domain(&self, src_ip: IpAddr, dst_ip: IpAddr) -> Option<String> {
        if let Some(domain) = self.dns_ip_to_domain.get(&dst_ip) {
            return Some(domain.clone());
        }
        self.last_dns_by_client.get(&src_ip).cloned()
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
            .or_else(|| tls_audit.and_then(|t| t.sni.clone()))
            .or_else(|| self.last_dns_by_client.get(&c.src_ip).cloned());

        let (flow_packets, flow_bytes) = self.flow_counters.get(&ep_key).copied().unwrap_or((0, 0));

        let process = c
            .flow_key
            .and_then(|fk| {
                self.tracked_flows
                    .get(&SessionKey::from_flow(fk, 6))
                    .or_else(|| self.tracked_flows.get(&SessionKey::from_flow(fk, 17)))
                    .and_then(|tf| tf.process.clone())
                    .or_else(|| {
                        attributor
                            .resolve(AttrL4Proto::Tcp, fk.src_ip, fk.src_port)
                            .or_else(|| {
                                attributor.resolve(AttrL4Proto::Udp, fk.src_ip, fk.src_port)
                            })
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
