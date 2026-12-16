use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::{L4Proto, NetworkInfo, TransportInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Critical => "CRIT",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdConfig {
    pub port_scan_ports: usize,
    pub port_scan_hosts: usize,
    pub port_scan_window_secs: u64,
    pub syn_flood_count: usize,
    pub syn_flood_window_secs: u64,
    pub syn_ack_ratio_max: f64,
    pub dns_entropy_threshold: f64,
    pub dns_min_label_len: usize,
    pub dns_spike_count: usize,
    pub dns_spike_window_secs: u64,
    pub arp_spoof_window_secs: u64,
    pub alert_cooldown_secs: u64,
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            port_scan_ports: 15,
            port_scan_hosts: 10,
            port_scan_window_secs: 10,
            syn_flood_count: 100,
            syn_flood_window_secs: 5,
            syn_ack_ratio_max: 0.1,
            dns_entropy_threshold: 3.8,
            dns_min_label_len: 24,
            dns_spike_count: 50,
            dns_spike_window_secs: 10,
            arp_spoof_window_secs: 300,
            alert_cooldown_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BeaconConfig {
    pub min_samples: usize,
    pub min_span_secs: f64,
    pub min_mean_interval_secs: f64,
    pub window_size: usize,
    pub max_tuples: usize,
    pub confidence_divisor: f64,
    pub warn_threshold: f64,
    pub critical_threshold: f64,
    pub allowlist_ips: Vec<IpAddr>,
    pub allowlist_domains: Vec<String>,
}

impl Default for BeaconConfig {
    fn default() -> Self {
        Self {
            min_samples: 8,
            min_span_secs: 30.0,
            min_mean_interval_secs: 2.0,
            window_size: 32,
            max_tuples: 5_000,
            confidence_divisor: 12.0,
            warn_threshold: 0.70,
            critical_threshold: 0.85,
            allowlist_ips: Vec::new(),
            allowlist_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SlicerConfig {
    pub pre_trigger_secs: u64,
    pub post_trigger_secs: u64,
    pub ring_max_age_secs: u64,
    pub ring_max_bytes: usize,
    pub max_pending_slices: usize,
}

impl Default for SlicerConfig {
    fn default() -> Self {
        Self {
            pre_trigger_secs: 30,
            post_trigger_secs: 10,
            ring_max_age_secs: 60,
            ring_max_bytes: 50 * 1024 * 1024,
            max_pending_slices: 64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BaselineConfig {
    pub learning_window_secs: u64,
    pub enabled_in_live: bool,
    pub enabled_in_replay: bool,
    pub max_entries: usize,
}

impl Default for BaselineConfig {
    fn default() -> Self {
        Self {
            learning_window_secs: 60,
            enabled_in_live: true,
            enabled_in_replay: false,
            max_entries: 10_000,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchlistConfig {
    pub ja4: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PqcPolicyConfig {
    pub sensitive_domains: Vec<String>,
    pub alert_on_classical_tls12: bool,
}

impl Default for PqcPolicyConfig {
    fn default() -> Self {
        Self {
            sensitive_domains: Vec::new(),
            alert_on_classical_tls12: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub sqlite_batch_ms: u64,
    pub webhook_url: Option<String>,
    pub webhook_min_severity: Severity,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_batch_ms: 500,
            webhook_url: None,
            webhook_min_severity: Severity::Critical,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EnrichConfig {
    pub mmdb_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub thresholds: ThresholdConfig,
    pub beacon: BeaconConfig,
    pub slicer: SlicerConfig,
    pub baseline: BaselineConfig,
    pub watchlist: WatchlistConfig,
    pub pqc: PqcPolicyConfig,
    pub storage: StorageConfig,
    pub enrich: EnrichConfig,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
}

impl Config {
    pub fn from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path)?;
        let cfg: Config = toml::from_str(&raw)?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterExpr {
    Ip(IpAddr),
    Port(u16),
    Proto(String),
    SniContains(String),
    Ja4(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PacketFilterTarget {
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub arp_sender_ip: Option<Ipv4Addr>,
    pub arp_target_ip: Option<Ipv4Addr>,
    pub is_arp: bool,
    pub l4_proto: Option<L4Proto>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub has_dns: bool,
    pub has_http: bool,
    pub has_tls: bool,
    pub snis_lower: Vec<String>,
    pub ja4s: Vec<String>,
}

impl PacketFilterTarget {
    pub fn from_analysis(analysis: &PacketAnalysis) -> Self {
        let mut target = Self::default();
        match &analysis.decoded.network {
            Some(NetworkInfo::Ip {
                src_ip,
                dst_ip,
                proto,
                ..
            }) => {
                target.src_ip = Some(*src_ip);
                target.dst_ip = Some(*dst_ip);
                target.l4_proto = Some(*proto);
            }
            Some(NetworkInfo::Arp(arp)) => {
                target.is_arp = true;
                target.arp_sender_ip = Some(arp.sender_ip);
                target.arp_target_ip = Some(arp.target_ip);
            }
            None => {}
        }
        match &analysis.decoded.transport {
            Some(TransportInfo::Tcp(t)) => {
                target.src_port = Some(t.src_port);
                target.dst_port = Some(t.dst_port);
            }
            Some(TransportInfo::Udp(u)) => {
                target.src_port = Some(u.src_port);
                target.dst_port = Some(u.dst_port);
            }
            _ => {}
        }
        for ev in &analysis.app_events {
            match ev {
                AppEvent::Dns(_) => target.has_dns = true,
                AppEvent::Http { .. } => target.has_http = true,
                AppEvent::TlsHandshake { audit, .. } => {
                    target.has_tls = true;
                    if let Some(sni) = &audit.sni {
                        target.snis_lower.push(sni.to_ascii_lowercase());
                    }
                    if let Some(ja4) = &audit.ja4 {
                        target.ja4s.push(ja4.ja4.clone());
                    }
                }
                AppEvent::FtpCredential { .. } => {}
            }
        }
        target
    }
}

pub trait FilterInspectable {
    fn has_ip(&self, target: IpAddr) -> bool;
    fn has_port(&self, target: u16) -> bool;
    fn matches_proto(&self, proto: &str) -> bool;
    fn has_sni_substr(&self, sub_lower: &str) -> bool;
    fn has_ja4(&self, ja4: &str) -> bool;
}

impl FilterInspectable for PacketAnalysis {
    fn has_ip(&self, target: IpAddr) -> bool {
        match &self.decoded.network {
            Some(NetworkInfo::Ip { src_ip, dst_ip, .. }) => *src_ip == target || *dst_ip == target,
            Some(NetworkInfo::Arp(arp)) => {
                IpAddr::V4(arp.sender_ip) == target || IpAddr::V4(arp.target_ip) == target
            }
            None => false,
        }
    }

    fn has_port(&self, target: u16) -> bool {
        match &self.decoded.transport {
            Some(TransportInfo::Tcp(t)) => t.src_port == target || t.dst_port == target,
            Some(TransportInfo::Udp(u)) => u.src_port == target || u.dst_port == target,
            _ => false,
        }
    }

    fn matches_proto(&self, proto: &str) -> bool {
        match proto {
            "arp" => matches!(self.decoded.network, Some(NetworkInfo::Arp(_))),
            "tcp" => matches!(
                self.decoded.network,
                Some(NetworkInfo::Ip {
                    proto: L4Proto::Tcp,
                    ..
                })
            ),
            "udp" => matches!(
                self.decoded.network,
                Some(NetworkInfo::Ip {
                    proto: L4Proto::Udp,
                    ..
                })
            ),
            "dns" => self
                .app_events
                .iter()
                .any(|e| matches!(e, AppEvent::Dns(_))),
            "http" => self
                .app_events
                .iter()
                .any(|e| matches!(e, AppEvent::Http { .. })),
            "tls" => self
                .app_events
                .iter()
                .any(|e| matches!(e, AppEvent::TlsHandshake { .. })),
            _ => false,
        }
    }

    fn has_sni_substr(&self, sub_lower: &str) -> bool {
        self.app_events.iter().any(|e| match e {
            AppEvent::TlsHandshake { audit, .. } => audit
                .sni
                .as_ref()
                .is_some_and(|s| s.to_ascii_lowercase().contains(sub_lower)),
            _ => false,
        })
    }

    fn has_ja4(&self, ja4: &str) -> bool {
        self.app_events.iter().any(|e| match e {
            AppEvent::TlsHandshake { audit, .. } => {
                audit.ja4.as_ref().is_some_and(|j| j.ja4 == ja4)
            }
            _ => false,
        })
    }
}

impl FilterInspectable for PacketFilterTarget {
    fn has_ip(&self, target: IpAddr) -> bool {
        self.src_ip == Some(target)
            || self.dst_ip == Some(target)
            || self.arp_sender_ip.map(IpAddr::V4) == Some(target)
            || self.arp_target_ip.map(IpAddr::V4) == Some(target)
    }

    fn has_port(&self, target: u16) -> bool {
        self.src_port == Some(target) || self.dst_port == Some(target)
    }

    fn matches_proto(&self, proto: &str) -> bool {
        match proto {
            "arp" => self.is_arp,
            "tcp" => self.l4_proto == Some(L4Proto::Tcp),
            "udp" => self.l4_proto == Some(L4Proto::Udp),
            "dns" => self.has_dns,
            "http" => self.has_http,
            "tls" => self.has_tls,
            _ => false,
        }
    }

    fn has_sni_substr(&self, sub_lower: &str) -> bool {
        self.snis_lower.iter().any(|s| s.contains(sub_lower))
    }

    fn has_ja4(&self, ja4: &str) -> bool {
        self.ja4s.iter().any(|j| j == ja4)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DisplayFilter {
    clauses: Vec<FilterExpr>,
}

impl DisplayFilter {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let mut clauses = Vec::new();
        for token in expr.split_whitespace() {
            if token.eq_ignore_ascii_case("and") || token == "&&" {
                continue;
            }
            if let Some(ip_str) = token.strip_prefix("ip==") {
                let ip: IpAddr = ip_str
                    .parse()
                    .map_err(|_| format!("invalid ip filter: {ip_str}"))?;
                clauses.push(FilterExpr::Ip(ip));
            } else if let Some(port_str) = token.strip_prefix("port==") {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| format!("invalid port filter: {port_str}"))?;
                clauses.push(FilterExpr::Port(port));
            } else if let Some(proto_str) = token.strip_prefix("proto==") {
                clauses.push(FilterExpr::Proto(proto_str.to_ascii_lowercase()));
            } else if let Some(sni_sub) = token.strip_prefix("sni~=") {
                clauses.push(FilterExpr::SniContains(sni_sub.to_ascii_lowercase()));
            } else if let Some(ja4_val) = token.strip_prefix("ja4==") {
                clauses.push(FilterExpr::Ja4(ja4_val.to_string()));
            } else {
                return Err(format!("unsupported filter token: {token}"));
            }
        }
        Ok(Self { clauses })
    }

    pub fn matches(&self, analysis: &PacketAnalysis) -> bool {
        self.matches_target(analysis)
    }

    pub fn matches_target<T: FilterInspectable>(&self, item: &T) -> bool {
        if self.clauses.is_empty() {
            return true;
        }
        self.clauses.iter().all(|c| match c {
            FilterExpr::Ip(target) => item.has_ip(*target),
            FilterExpr::Port(target) => item.has_port(*target),
            FilterExpr::Proto(proto) => item.matches_proto(proto.as_str()),
            FilterExpr::SniContains(sub) => item.has_sni_substr(sub.as_str()),
            FilterExpr::Ja4(target) => item.has_ja4(target.as_str()),
        })
    }
}
