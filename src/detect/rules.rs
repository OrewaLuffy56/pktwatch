use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};

use crate::config::{Config, Severity};
use crate::decode::analyzer::{AppEvent, PacketAnalysis};
use crate::decode::dns::shannon_entropy;
use crate::decode::pqc::{is_weak_cipher_suite, PqcAuditStatus};
use crate::decode::tcp_reassembly::FlowKey;
use crate::decode::{NetworkInfo, TransportInfo};
use crate::detect::beacon::{is_beacon_excluded_target, BeaconEvaluation, BeaconTracker};

const MAX_TRACKED_KEYS: usize = 10_000;

/// Bounded LRU-style key-value store to ensure hard memory caps across all rule state tables.
pub struct BoundedMap<K, V> {
    max_entries: usize,
    entries: HashMap<K, (V, u64)>,
    lru: VecDeque<(K, u64)>,
    next_gen: u64,
}

impl<K: Eq + Hash + Clone, V> BoundedMap<K, V> {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    pub fn get_or_insert_with(&mut self, key: K, init: impl FnOnce() -> V) -> &mut V {
        let gen = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);

        if !self.entries.contains_key(&key) {
            let target = self.max_entries.saturating_sub(1);
            while self.entries.len() > target {
                let Some((old_k, old_g)) = self.lru.pop_front() else {
                    break;
                };
                if let Some((_, g)) = self.entries.get(&old_k) {
                    if *g == old_g {
                        self.entries.remove(&old_k);
                    }
                }
            }
            if self.lru.len() > self.max_entries.saturating_mul(2).max(64) {
                let mut pairs: Vec<(u64, K)> = self
                    .entries
                    .iter()
                    .map(|(k, (_, g))| (*g, k.clone()))
                    .collect();
                pairs.sort_unstable_by_key(|(g, _)| *g);
                self.lru.clear();
                for (g, k) in pairs {
                    self.lru.push_back((k, g));
                }
            }
        }

        self.lru.push_back((key.clone(), gen));
        let entry = self.entries.entry(key).or_insert_with(|| (init(), gen));
        entry.1 = gen;
        &mut entry.0
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key).map(|(v, _)| v)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(v, _)| v)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values().map(|(v, _)| v)
    }
}

#[derive(Debug, Clone)]
pub struct AlertCandidate {
    pub rule_id: String,
    pub severity: Severity,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub dedup_src_ip: IpAddr,
    pub title: String,
    pub summary: String,
    pub timestamp_ns: i64,
    pub related_domain: Option<String>,
    pub flow_key: Option<FlowKey>,
    pub beacon_eval: Option<BeaconEvaluation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CanonicalPair {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
}

impl CanonicalPair {
    fn from_flow(f: FlowKey) -> Self {
        if (f.src_ip, f.src_port) <= (f.dst_ip, f.dst_port) {
            Self {
                a_ip: f.src_ip,
                a_port: f.src_port,
                b_ip: f.dst_ip,
                b_port: f.dst_port,
            }
        } else {
            Self {
                a_ip: f.dst_ip,
                a_port: f.dst_port,
                b_ip: f.src_ip,
                b_port: f.src_port,
            }
        }
    }
}

pub struct RuleEngine {
    config: Config,
    is_live: bool,
    baseline_start_ns: Option<i64>,

    // Vertical port scan: (src_ip, dst_ip) -> deque of (ts_ns, dst_port)
    vertical_scans: BoundedMap<(IpAddr, IpAddr), VecDeque<(i64, u16)>>,
    // Horizontal port scan: src_ip -> deque of (ts_ns, dst_ip)
    horizontal_scans: BoundedMap<IpAddr, VecDeque<(i64, IpAddr)>>,
    // SYN flood: (dst_ip, dst_port) -> (syn_timestamps, syn_ack_timestamps)
    syn_floods: BoundedMap<(IpAddr, u16), (VecDeque<i64>, VecDeque<i64>)>,
    // DNS query spike: src_ip -> deque of query ts_ns
    dns_spikes: BoundedMap<IpAddr, VecDeque<i64>>,
    // ARP cache: ipv4 -> (mac, last_seen_ns)
    arp_bindings: BoundedMap<Ipv4Addr, ([u8; 6], i64)>,

    // Baseline drift sets (bounded)
    seen_macs: BoundedMap<[u8; 6], ()>,
    seen_domains: BoundedMap<String, ()>,
    seen_host_ja4: BoundedMap<(IpAddr, String), ()>,

    // Flow direction tracker so BeaconTracker tracks outbound client->server traffic only
    client_directions: BoundedMap<CanonicalPair, FlowKey>,
    pub beacon_tracker: BeaconTracker,
}

impl RuleEngine {
    pub fn new(config: Config, is_live: bool) -> Self {
        let beacon_tracker = BeaconTracker::new(config.beacon.clone());
        let baseline_cap = config.baseline.max_entries.max(1);
        Self {
            config,
            is_live,
            baseline_start_ns: None,
            vertical_scans: BoundedMap::new(MAX_TRACKED_KEYS),
            horizontal_scans: BoundedMap::new(MAX_TRACKED_KEYS),
            syn_floods: BoundedMap::new(MAX_TRACKED_KEYS),
            dns_spikes: BoundedMap::new(MAX_TRACKED_KEYS),
            arp_bindings: BoundedMap::new(MAX_TRACKED_KEYS),
            seen_macs: BoundedMap::new(baseline_cap),
            seen_domains: BoundedMap::new(baseline_cap),
            seen_host_ja4: BoundedMap::new(baseline_cap),
            client_directions: BoundedMap::new(MAX_TRACKED_KEYS),
            beacon_tracker,
        }
    }

    fn baseline_active(&self) -> bool {
        if self.is_live {
            self.config.baseline.enabled_in_live
        } else {
            self.config.baseline.enabled_in_replay
        }
    }

    fn is_in_warmup(&mut self, ts_ns: i64) -> bool {
        let start = *self.baseline_start_ns.get_or_insert(ts_ns);
        let window_ns = i64::try_from(self.config.baseline.learning_window_secs)
            .unwrap_or(60)
            .saturating_mul(1_000_000_000);
        ts_ns.saturating_sub(start) < window_ns
    }

    fn domain_matches_list(domain: &str, patterns: &[String]) -> bool {
        let lower = domain.to_ascii_lowercase();
        patterns.iter().any(|p| {
            let pat = p.to_ascii_lowercase();
            lower == pat || lower.ends_with(&format!(".{pat}"))
        })
    }

    fn resolve_outbound_client_flow(&mut self, flow: FlowKey, is_syn_only: bool) -> bool {
        let canon = CanonicalPair::from_flow(flow);
        if is_syn_only {
            let dir = self.client_directions.get_or_insert_with(canon, || flow);
            *dir = flow;
            return true;
        }
        if let Some(known_client) = self.client_directions.get(&canon) {
            return *known_client == flow;
        }
        // Heuristic for mid-stream / UDP: well-known server ports on src indicate server->client response
        let src_is_well_known =
            matches!(flow.src_port, 21 | 22 | 53 | 80 | 123 | 443 | 8080 | 8443)
                && flow.dst_port >= 1024;
        if src_is_well_known {
            let rev = flow.reverse();
            self.client_directions.get_or_insert_with(canon, || rev);
            false
        } else {
            self.client_directions.get_or_insert_with(canon, || flow);
            true
        }
    }

    pub fn evaluate(
        &mut self,
        analysis: &PacketAnalysis,
        correlated_domain: Option<&str>,
    ) -> Vec<AlertCandidate> {
        let mut out = Vec::new();
        let ts_ns = analysis.decoded.timestamp_ns;
        let baseline_enabled = self.baseline_active();
        let in_warmup = if baseline_enabled {
            self.is_in_warmup(ts_ns)
        } else {
            false
        };

        // Baseline: new local MAC check
        if baseline_enabled {
            if let Some(mac) = analysis.decoded.src_mac {
                if mac != [0; 6] && !self.seen_macs.contains_key(&mac) {
                    self.seen_macs.get_or_insert_with(mac, || ());
                    if !in_warmup {
                        let src_ip = match &analysis.decoded.network {
                            Some(NetworkInfo::Ip { src_ip, .. }) => *src_ip,
                            Some(NetworkInfo::Arp(a)) => IpAddr::V4(a.sender_ip),
                            None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        };
                        out.push(AlertCandidate {
                            rule_id: "BASELINE_NEW_MAC".to_string(),
                            severity: Severity::Info,
                            src_ip,
                            dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                            dst_port: 0,
                            dedup_src_ip: src_ip,
                            title: "First-seen MAC address after baseline warmup".to_string(),
                            summary: format!(
                                "New MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} observed",
                                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                            ),
                            timestamp_ns: ts_ns,
                            related_domain: None,
                            flow_key: None,
                            beacon_eval: None,
                        });
                    }
                }
            }
        }

        // L3 / L4 Rules
        match &analysis.decoded.network {
            Some(NetworkInfo::Arp(arp)) => {
                self.check_arp_spoof(arp, ts_ns, &mut out);
            }
            Some(NetworkInfo::Ip { src_ip, dst_ip, .. }) => {
                if self.config.watchlist.ips.contains(dst_ip) {
                    let (src_port, dst_port, fk) = match &analysis.decoded.transport {
                        Some(TransportInfo::Tcp(t)) => (
                            t.src_port,
                            t.dst_port,
                            Some(FlowKey {
                                src_ip: *src_ip,
                                src_port: t.src_port,
                                dst_ip: *dst_ip,
                                dst_port: t.dst_port,
                            }),
                        ),
                        Some(TransportInfo::Udp(u)) => (
                            u.src_port,
                            u.dst_port,
                            Some(FlowKey {
                                src_ip: *src_ip,
                                src_port: u.src_port,
                                dst_ip: *dst_ip,
                                dst_port: u.dst_port,
                            }),
                        ),
                        _ => (0, 0, None),
                    };
                    let _ = src_port;
                    out.push(AlertCandidate {
                        rule_id: "WATCHLIST_MATCH".to_string(),
                        severity: Severity::Critical,
                        src_ip: *src_ip,
                        dst_ip: *dst_ip,
                        dst_port,
                        dedup_src_ip: *src_ip,
                        title: "Watchlist destination IP match".to_string(),
                        summary: format!("Traffic to watchlisted IP {dst_ip}:{dst_port}"),
                        timestamp_ns: ts_ns,
                        related_domain: correlated_domain.map(str::to_string),
                        flow_key: fk,
                        beacon_eval: None,
                    });
                }

                match &analysis.decoded.transport {
                    Some(TransportInfo::Tcp(tcp)) => {
                        let flow = FlowKey {
                            src_ip: *src_ip,
                            src_port: tcp.src_port,
                            dst_ip: *dst_ip,
                            dst_port: tcp.dst_port,
                        };
                        // Protocol Violations: Xmas / Null
                        if tcp.flags.is_xmas() {
                            out.push(AlertCandidate {
                                rule_id: "TCP_XMAS_SCAN".to_string(),
                                severity: Severity::Warn,
                                src_ip: *src_ip,
                                dst_ip: *dst_ip,
                                dst_port: tcp.dst_port,
                                dedup_src_ip: *src_ip,
                                title: "TCP Xmas scan packet".to_string(),
                                summary: format!(
                                    "FIN+PSH+URG packet from {src_ip}:{} -> {dst_ip}:{}",
                                    tcp.src_port, tcp.dst_port
                                ),
                                timestamp_ns: ts_ns,
                                related_domain: None,
                                flow_key: Some(flow),
                                beacon_eval: None,
                            });
                        } else if tcp.flags.is_null() {
                            out.push(AlertCandidate {
                                rule_id: "TCP_NULL_SCAN".to_string(),
                                severity: Severity::Warn,
                                src_ip: *src_ip,
                                dst_ip: *dst_ip,
                                dst_port: tcp.dst_port,
                                dedup_src_ip: *src_ip,
                                title: "TCP Null scan packet".to_string(),
                                summary: format!(
                                    "Zero-flags TCP packet from {src_ip}:{} -> {dst_ip}:{}",
                                    tcp.src_port, tcp.dst_port
                                ),
                                timestamp_ns: ts_ns,
                                related_domain: None,
                                flow_key: Some(flow),
                                beacon_eval: None,
                            });
                        }

                        // Port scan & SYN flood
                        if tcp.flags.is_syn_only() {
                            self.check_port_scan(
                                *src_ip,
                                tcp.src_port,
                                *dst_ip,
                                tcp.dst_port,
                                ts_ns,
                                &mut out,
                            );
                            self.check_syn_flood(
                                *src_ip,
                                tcp.src_port,
                                *dst_ip,
                                tcp.dst_port,
                                true,
                                ts_ns,
                                &mut out,
                            );
                        } else if tcp.flags.is_syn_ack() {
                            // Server src_ip:src_port responds with SYN-ACK
                            self.check_syn_flood(
                                *dst_ip,
                                tcp.dst_port,
                                *src_ip,
                                tcp.src_port,
                                false,
                                ts_ns,
                                &mut out,
                            );
                        }

                        // Beacon tracking for outbound TCP payloads
                        let flow = FlowKey {
                            src_ip: *src_ip,
                            src_port: tcp.src_port,
                            dst_ip: *dst_ip,
                            dst_port: tcp.dst_port,
                        };
                        let is_outbound =
                            self.resolve_outbound_client_flow(flow, tcp.flags.is_syn_only());
                        if is_outbound
                            && !analysis.decoded.payload.is_empty()
                            && !is_beacon_excluded_target(*src_ip, *dst_ip, tcp.dst_port)
                        {
                            if let Some(eval) = self.beacon_tracker.record_outbound(
                                flow,
                                ts_ns,
                                analysis.decoded.payload.len(),
                                correlated_domain,
                            ) {
                                if let Some(sev) = eval.severity {
                                    out.push(AlertCandidate {
                                        rule_id: "C2_BEACON_SUSPECTED".to_string(),
                                        severity: sev,
                                        src_ip: *src_ip,
                                        dst_ip: *dst_ip,
                                        dst_port: tcp.dst_port,
                                        dedup_src_ip: *src_ip,
                                        title: "Periodic C2 beaconing suspected".to_string(),
                                        summary: format!(
                                            "{} periodic ~{:.0}B beacons to {dst_ip}:{} (mean={:.2}s, score={:.2})",
                                            eval.sample_count,
                                            eval.mean_payload_bytes,
                                            tcp.dst_port,
                                            eval.mean_interval_secs,
                                            eval.beacon_score
                                        ),
                                        timestamp_ns: ts_ns,
                                        related_domain: correlated_domain.map(str::to_string),
                                        flow_key: Some(flow),
                                        beacon_eval: Some(eval),
                                    });
                                }
                            }
                        }
                    }
                    Some(TransportInfo::Udp(udp)) => {
                        let flow = FlowKey {
                            src_ip: *src_ip,
                            src_port: udp.src_port,
                            dst_ip: *dst_ip,
                            dst_port: udp.dst_port,
                        };
                        let is_outbound = self.resolve_outbound_client_flow(flow, false);
                        if is_outbound
                            && udp.dst_port != 53
                            && !analysis.decoded.payload.is_empty()
                            && !is_beacon_excluded_target(*src_ip, *dst_ip, udp.dst_port)
                        {
                            if let Some(eval) = self.beacon_tracker.record_outbound(
                                flow,
                                ts_ns,
                                analysis.decoded.payload.len(),
                                correlated_domain,
                            ) {
                                if let Some(sev) = eval.severity {
                                    out.push(AlertCandidate {
                                        rule_id: "C2_BEACON_SUSPECTED".to_string(),
                                        severity: sev,
                                        src_ip: *src_ip,
                                        dst_ip: *dst_ip,
                                        dst_port: udp.dst_port,
                                        dedup_src_ip: *src_ip,
                                        title: "Periodic UDP C2 beaconing suspected".to_string(),
                                        summary: format!(
                                            "{} periodic ~{:.0}B UDP beacons to {dst_ip}:{} (score={:.2})",
                                            eval.sample_count,
                                            eval.mean_payload_bytes,
                                            udp.dst_port,
                                            eval.beacon_score
                                        ),
                                        timestamp_ns: ts_ns,
                                        related_domain: correlated_domain.map(str::to_string),
                                        flow_key: Some(flow),
                                        beacon_eval: Some(eval),
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            None => {}
        }

        // L7 Application Event Rules
        let (pkt_src_ip, pkt_src_port, pkt_dst_ip, pkt_dst_port) =
            match (&analysis.decoded.network, &analysis.decoded.transport) {
                (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Tcp(t))) => {
                    (*src_ip, t.src_port, *dst_ip, t.dst_port)
                }
                (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Udp(u))) => {
                    (*src_ip, u.src_port, *dst_ip, u.dst_port)
                }
                (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), _) => (*src_ip, 0, *dst_ip, 0),
                _ => (
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    0,
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    0,
                ),
            };

        for ev in &analysis.app_events {
            match ev {
                AppEvent::Dns(dns) if !dns.is_response => {
                    self.check_dns_rules(
                        pkt_src_ip,
                        pkt_src_port,
                        pkt_dst_ip,
                        pkt_dst_port,
                        dns,
                        ts_ns,
                        baseline_enabled,
                        in_warmup,
                        &mut out,
                    );
                }
                AppEvent::Http { flow, message } => {
                    if let Some(cred) = &message.auth_credential {
                        out.push(AlertCandidate {
                            rule_id: "CLEARTEXT_CRED".to_string(),
                            severity: Severity::Warn,
                            src_ip: flow.src_ip,
                            dst_ip: flow.dst_ip,
                            dst_port: flow.dst_port,
                            dedup_src_ip: flow.src_ip,
                            title: "Cleartext HTTP credential observed".to_string(),
                            summary: format!(
                                "HTTP Authorization ({}) over cleartext TCP to {}:{}",
                                cred.preview, flow.dst_ip, flow.dst_port
                            ),
                            timestamp_ns: ts_ns,
                            related_domain: message.host.clone(),
                            flow_key: Some(*flow),
                            beacon_eval: None,
                        });
                    }
                }
                AppEvent::FtpCredential { flow, command } => {
                    out.push(AlertCandidate {
                        rule_id: "CLEARTEXT_CRED".to_string(),
                        severity: Severity::Warn,
                        src_ip: flow.src_ip,
                        dst_ip: flow.dst_ip,
                        dst_port: flow.dst_port,
                        dedup_src_ip: flow.src_ip,
                        title: "Cleartext FTP credential command".to_string(),
                        summary: format!(
                            "{command} sent in cleartext to {}:{}",
                            flow.dst_ip, flow.dst_port
                        ),
                        timestamp_ns: ts_ns,
                        related_domain: None,
                        flow_key: Some(*flow),
                        beacon_eval: None,
                    });
                }
                AppEvent::TlsHandshake {
                    flow,
                    audit,
                    client_hello,
                    server_hello,
                } => {
                    let client_ip = audit.flow_c2s.src_ip;
                    let server_ip = audit.flow_c2s.dst_ip;
                    let server_port = audit.flow_c2s.dst_port;

                    // Watchlist JA4 / SNI
                    if let Some(ja4) = &audit.ja4 {
                        if self.config.watchlist.ja4.contains(&ja4.ja4) {
                            out.push(AlertCandidate {
                                rule_id: "WATCHLIST_MATCH".to_string(),
                                severity: Severity::Critical,
                                src_ip: client_ip,
                                dst_ip: server_ip,
                                dst_port: server_port,
                                dedup_src_ip: client_ip,
                                title: "Watchlist JA4 fingerprint match".to_string(),
                                summary: format!("Client matched watchlisted JA4 {}", ja4.ja4),
                                timestamp_ns: ts_ns,
                                related_domain: audit.sni.clone(),
                                flow_key: Some(audit.flow_c2s),
                                beacon_eval: None,
                            });
                        }

                        if baseline_enabled && client_hello.is_some() {
                            let bkey = (client_ip, ja4.ja4.clone());
                            if !self.seen_host_ja4.contains_key(&bkey) {
                                self.seen_host_ja4.get_or_insert_with(bkey, || ());
                                if !in_warmup {
                                    out.push(AlertCandidate {
                                        rule_id: "BASELINE_NEW_JA4".to_string(),
                                        severity: Severity::Info,
                                        src_ip: client_ip,
                                        dst_ip: server_ip,
                                        dst_port: server_port,
                                        dedup_src_ip: client_ip,
                                        title: "First-seen JA4 fingerprint for host".to_string(),
                                        summary: format!(
                                            "Host {client_ip} emitted new JA4 {}",
                                            ja4.ja4
                                        ),
                                        timestamp_ns: ts_ns,
                                        related_domain: audit.sni.clone(),
                                        flow_key: Some(audit.flow_c2s),
                                        beacon_eval: None,
                                    });
                                }
                            }
                        }
                    }

                    if let Some(sni) = &audit.sni {
                        if Self::domain_matches_list(sni, &self.config.watchlist.domains) {
                            out.push(AlertCandidate {
                                rule_id: "WATCHLIST_MATCH".to_string(),
                                severity: Severity::Critical,
                                src_ip: client_ip,
                                dst_ip: server_ip,
                                dst_port: server_port,
                                dedup_src_ip: client_ip,
                                title: "Watchlist TLS SNI domain match".to_string(),
                                summary: format!("TLS SNI matched watchlisted domain {sni}"),
                                timestamp_ns: ts_ns,
                                related_domain: Some(sni.clone()),
                                flow_key: Some(audit.flow_c2s),
                                beacon_eval: None,
                            });
                        }
                        if baseline_enabled && client_hello.is_some() {
                            let dkey = sni.to_ascii_lowercase();
                            if !self.seen_domains.contains_key(&dkey) {
                                self.seen_domains.get_or_insert_with(dkey, || ());
                                if !in_warmup {
                                    out.push(AlertCandidate {
                                        rule_id: "BASELINE_NEW_DOMAIN".to_string(),
                                        severity: Severity::Info,
                                        src_ip: client_ip,
                                        dst_ip: server_ip,
                                        dst_port: server_port,
                                        dedup_src_ip: client_ip,
                                        title: "First-seen outbound SNI domain".to_string(),
                                        summary: format!("New TLS SNI domain observed: {sni}"),
                                        timestamp_ns: ts_ns,
                                        related_domain: Some(sni.clone()),
                                        flow_key: Some(audit.flow_c2s),
                                        beacon_eval: None,
                                    });
                                }
                            }
                        }
                    }

                    // Weak TLS checks
                    if let Some(sh) = server_hello {
                        let ver = sh.selected_version.unwrap_or(sh.legacy_version);
                        if ver < 0x0303 || is_weak_cipher_suite(sh.cipher_suite) {
                            out.push(AlertCandidate {
                                rule_id: "WEAK_TLS".to_string(),
                                severity: Severity::Warn,
                                src_ip: client_ip,
                                dst_ip: server_ip,
                                dst_port: server_port,
                                dedup_src_ip: client_ip,
                                title: "Weak/deprecated TLS version or cipher negotiated".to_string(),
                                summary: format!(
                                    "Server {server_ip}:{server_port} negotiated version={ver:#06x} cipher={:#06x}",
                                    sh.cipher_suite
                                ),
                                timestamp_ns: ts_ns,
                                related_domain: audit.sni.clone(),
                                flow_key: Some(*flow),
                                beacon_eval: None,
                            });
                        }
                    } else if let Some(ch) = client_hello {
                        let max_ver = audit.client_tls_version.unwrap_or(ch.legacy_version);
                        let offers_weak = ch.cipher_suites.iter().any(|&c| is_weak_cipher_suite(c));
                        if max_ver < 0x0303 || offers_weak {
                            out.push(AlertCandidate {
                                rule_id: "WEAK_TLS".to_string(),
                                severity: Severity::Warn,
                                src_ip: client_ip,
                                dst_ip: server_ip,
                                dst_port: server_port,
                                dedup_src_ip: client_ip,
                                title: "Weak/deprecated TLS offered by client".to_string(),
                                summary: format!(
                                    "Client {client_ip} offered max_ver={max_ver:#06x} weak_cipher={offers_weak}"
                                ),
                                timestamp_ns: ts_ns,
                                related_domain: audit.sni.clone(),
                                flow_key: Some(*flow),
                                beacon_eval: None,
                            });
                        }
                    }

                    // PQC policy alerts on ServerHello completion (or obsolete draft offer)
                    match audit.status {
                        PqcAuditStatus::ObsoleteDraftPqc => {
                            out.push(AlertCandidate {
                                rule_id: "OBSOLETE_DRAFT_PQC".to_string(),
                                severity: Severity::Warn,
                                src_ip: client_ip,
                                dst_ip: server_ip,
                                dst_port: server_port,
                                dedup_src_ip: client_ip,
                                title: "Obsolete Kyber draft00 (0x6399) negotiated".to_string(),
                                summary: format!(
                                    "Flow to {server_ip}:{server_port} uses deprecated 0x6399 draft PQC"
                                ),
                                timestamp_ns: ts_ns,
                                related_domain: audit.sni.clone(),
                                flow_key: Some(audit.flow_c2s),
                                beacon_eval: None,
                            });
                        }
                        PqcAuditStatus::PqcDowngrade if server_hello.is_some() => {
                            out.push(AlertCandidate {
                                rule_id: "PQC_DOWNGRADE".to_string(),
                                severity: Severity::Warn,
                                src_ip: client_ip,
                                dst_ip: server_ip,
                                dst_port: server_port,
                                dedup_src_ip: client_ip,
                                title: "Post-quantum key exchange downgraded to classical".to_string(),
                                summary: format!(
                                    "Client offered hybrid PQC but server {server_ip}:{server_port} downgraded (hrr={})",
                                    audit.hrr_seen
                                ),
                                timestamp_ns: ts_ns,
                                related_domain: audit.sni.clone(),
                                flow_key: Some(audit.flow_c2s),
                                beacon_eval: None,
                            });
                        }
                        PqcAuditStatus::ClassicalOnly if server_hello.is_some() => {
                            let is_sensitive = audit.sni.as_deref().is_some_and(|s| {
                                Self::domain_matches_list(s, &self.config.pqc.sensitive_domains)
                            });
                            let tls_lt_13 =
                                audit.negotiated_tls_version.is_some_and(|v| v < 0x0304);
                            if is_sensitive
                                || (self.config.pqc.alert_on_classical_tls12 && tls_lt_13)
                            {
                                let sev = if is_sensitive {
                                    Severity::Warn
                                } else {
                                    Severity::Info
                                };
                                out.push(AlertCandidate {
                                    rule_id: "PQC_CLASSICAL_EXPOSURE".to_string(),
                                    severity: sev,
                                    src_ip: client_ip,
                                    dst_ip: server_ip,
                                    dst_port: server_port,
                                    dedup_src_ip: client_ip,
                                    title: "Harvest-Now-Decrypt-Later classical TLS exposure".to_string(),
                                    summary: format!(
                                        "Classical-only TLS session to {server_ip}:{server_port} (sensitive={is_sensitive})"
                                    ),
                                    timestamp_ns: ts_ns,
                                    related_domain: audit.sni.clone(),
                                    flow_key: Some(audit.flow_c2s),
                                    beacon_eval: None,
                                });
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        out
    }

    fn check_arp_spoof(
        &mut self,
        arp: &crate::decode::ArpInfo,
        ts_ns: i64,
        out: &mut Vec<AlertCandidate>,
    ) {
        if arp.sender_ip == Ipv4Addr::UNSPECIFIED || arp.sender_mac == [0; 6] {
            return;
        }
        let window_ns = i64::try_from(self.config.thresholds.arp_spoof_window_secs)
            .unwrap_or(300)
            .saturating_mul(1_000_000_000);

        let existing = self.arp_bindings.get(&arp.sender_ip).copied();
        if let Some((prev_mac, prev_ts)) = existing {
            if prev_mac != arp.sender_mac && ts_ns.saturating_sub(prev_ts) <= window_ns {
                let src_ip = IpAddr::V4(arp.sender_ip);
                let dst_ip = IpAddr::V4(arp.target_ip);
                out.push(AlertCandidate {
                    rule_id: "ARP_SPOOF".to_string(),
                    severity: Severity::Critical,
                    src_ip,
                    dst_ip,
                    dst_port: 0,
                    dedup_src_ip: src_ip,
                    title: "ARP IP-to-MAC address conflict detected".to_string(),
                    summary: format!(
                        "IP {} claimed by {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (was {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                        arp.sender_ip,
                        arp.sender_mac[0], arp.sender_mac[1], arp.sender_mac[2],
                        arp.sender_mac[3], arp.sender_mac[4], arp.sender_mac[5],
                        prev_mac[0], prev_mac[1], prev_mac[2],
                        prev_mac[3], prev_mac[4], prev_mac[5],
                    ),
                    timestamp_ns: ts_ns,
                    related_domain: None,
                    flow_key: None,
                    beacon_eval: None,
                });
            }
        }
        let entry = self
            .arp_bindings
            .get_or_insert_with(arp.sender_ip, || (arp.sender_mac, ts_ns));
        *entry = (arp.sender_mac, ts_ns);
    }

    fn check_port_scan(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        ts_ns: i64,
        out: &mut Vec<AlertCandidate>,
    ) {
        let window_ns = i64::try_from(self.config.thresholds.port_scan_window_secs)
            .unwrap_or(10)
            .saturating_mul(1_000_000_000);
        let cutoff = ts_ns.saturating_sub(window_ns);
        let flow = FlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };

        // Vertical scan: distinct destination ports to same (src_ip, dst_ip)
        let v_q = self
            .vertical_scans
            .get_or_insert_with((src_ip, dst_ip), VecDeque::new);
        v_q.push_back((ts_ns, dst_port));
        while v_q.front().is_some_and(|(t, _)| *t < cutoff) {
            v_q.pop_front();
        }
        let distinct_ports: HashSet<u16> = v_q.iter().map(|(_, p)| *p).collect();
        if distinct_ports.len() >= self.config.thresholds.port_scan_ports {
            out.push(AlertCandidate {
                rule_id: "PORT_SCAN".to_string(),
                severity: Severity::Warn,
                src_ip,
                dst_ip,
                dst_port,
                dedup_src_ip: src_ip,
                title: "Vertical TCP SYN port scan detected".to_string(),
                summary: format!(
                    "{src_ip} probed {} distinct ports on {dst_ip} within {}s",
                    distinct_ports.len(),
                    self.config.thresholds.port_scan_window_secs
                ),
                timestamp_ns: ts_ns,
                related_domain: None,
                flow_key: Some(flow),
                beacon_eval: None,
            });
            return;
        }

        // Horizontal scan: distinct destination hosts from same src_ip
        let h_q = self
            .horizontal_scans
            .get_or_insert_with(src_ip, VecDeque::new);
        h_q.push_back((ts_ns, dst_ip));
        while h_q.front().is_some_and(|(t, _)| *t < cutoff) {
            h_q.pop_front();
        }
        let distinct_hosts: HashSet<IpAddr> = h_q.iter().map(|(_, ip)| *ip).collect();
        if distinct_hosts.len() >= self.config.thresholds.port_scan_hosts {
            out.push(AlertCandidate {
                rule_id: "PORT_SCAN".to_string(),
                severity: Severity::Warn,
                src_ip,
                dst_ip,
                dst_port,
                dedup_src_ip: src_ip,
                title: "Horizontal TCP SYN host scan detected".to_string(),
                summary: format!(
                    "{src_ip} probed {} distinct hosts within {}s",
                    distinct_hosts.len(),
                    self.config.thresholds.port_scan_window_secs
                ),
                timestamp_ns: ts_ns,
                related_domain: None,
                flow_key: Some(flow),
                beacon_eval: None,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_syn_flood(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        target_ip: IpAddr,
        target_port: u16,
        is_syn: bool,
        ts_ns: i64,
        out: &mut Vec<AlertCandidate>,
    ) {
        let window_ns = i64::try_from(self.config.thresholds.syn_flood_window_secs)
            .unwrap_or(5)
            .saturating_mul(1_000_000_000);
        let cutoff = ts_ns.saturating_sub(window_ns);

        let (syns, syn_acks) = self
            .syn_floods
            .get_or_insert_with((target_ip, target_port), || {
                (VecDeque::new(), VecDeque::new())
            });

        if is_syn {
            syns.push_back(ts_ns);
        } else {
            syn_acks.push_back(ts_ns);
        }

        while syns.front().is_some_and(|t| *t < cutoff) {
            syns.pop_front();
        }
        while syn_acks.front().is_some_and(|t| *t < cutoff) {
            syn_acks.pop_front();
        }

        if is_syn && syns.len() >= self.config.thresholds.syn_flood_count {
            let ratio = (syn_acks.len() as f64) / (syns.len() as f64);
            if ratio < self.config.thresholds.syn_ack_ratio_max {
                out.push(AlertCandidate {
                    rule_id: "SYN_FLOOD".to_string(),
                    severity: Severity::Critical,
                    src_ip,
                    dst_ip: target_ip,
                    dst_port: target_port,
                    dedup_src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    title: "TCP SYN flood detected".to_string(),
                    summary: format!(
                        "{} SYNs to {target_ip}:{target_port} in {}s (SYN-ACK ratio {ratio:.3})",
                        syns.len(),
                        self.config.thresholds.syn_flood_window_secs
                    ),
                    timestamp_ns: ts_ns,
                    related_domain: None,
                    flow_key: Some(FlowKey {
                        src_ip,
                        src_port,
                        dst_ip: target_ip,
                        dst_port: target_port,
                    }),
                    beacon_eval: None,
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_dns_rules(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        dns: &crate::decode::dns::DnsMessage,
        ts_ns: i64,
        baseline_enabled: bool,
        in_warmup: bool,
        out: &mut Vec<AlertCandidate>,
    ) {
        let spike_window_ns = i64::try_from(self.config.thresholds.dns_spike_window_secs)
            .unwrap_or(10)
            .saturating_mul(1_000_000_000);
        let cutoff = ts_ns.saturating_sub(spike_window_ns);
        let flow = FlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };

        let q_times = self.dns_spikes.get_or_insert_with(src_ip, VecDeque::new);
        q_times.push_back(ts_ns);
        while q_times.front().is_some_and(|t| *t < cutoff) {
            q_times.pop_front();
        }
        if q_times.len() >= self.config.thresholds.dns_spike_count {
            out.push(AlertCandidate {
                rule_id: "DNS_QUERY_SPIKE".to_string(),
                severity: Severity::Warn,
                src_ip,
                dst_ip,
                dst_port,
                dedup_src_ip: src_ip,
                title: "DNS query rate spike detected".to_string(),
                summary: format!(
                    "{src_ip} sent {} DNS queries within {}s",
                    q_times.len(),
                    self.config.thresholds.dns_spike_window_secs
                ),
                timestamp_ns: ts_ns,
                related_domain: dns.questions.first().map(|q| q.name.clone()),
                flow_key: Some(flow),
                beacon_eval: None,
            });
        }

        for q in &dns.questions {
            if Self::domain_matches_list(&q.name, &self.config.watchlist.domains) {
                out.push(AlertCandidate {
                    rule_id: "WATCHLIST_MATCH".to_string(),
                    severity: Severity::Critical,
                    src_ip,
                    dst_ip,
                    dst_port,
                    dedup_src_ip: src_ip,
                    title: "Watchlist DNS domain query".to_string(),
                    summary: format!("DNS query for watchlisted domain {}", q.name),
                    timestamp_ns: ts_ns,
                    related_domain: Some(q.name.clone()),
                    flow_key: Some(flow),
                    beacon_eval: None,
                });
            }

            if baseline_enabled {
                let dkey = q.name.to_ascii_lowercase();
                if !self.seen_domains.contains_key(&dkey) {
                    self.seen_domains.get_or_insert_with(dkey, || ());
                    if !in_warmup {
                        out.push(AlertCandidate {
                            rule_id: "BASELINE_NEW_DOMAIN".to_string(),
                            severity: Severity::Info,
                            src_ip,
                            dst_ip,
                            dst_port,
                            dedup_src_ip: src_ip,
                            title: "First-seen DNS queried domain".to_string(),
                            summary: format!("New DNS domain queried: {}", q.name),
                            timestamp_ns: ts_ns,
                            related_domain: Some(q.name.clone()),
                            flow_key: Some(flow),
                            beacon_eval: None,
                        });
                    }
                }
            }

            for label in q.name.split('.') {
                if label.len() >= self.config.thresholds.dns_min_label_len {
                    let ent = shannon_entropy(label);
                    if ent > self.config.thresholds.dns_entropy_threshold {
                        out.push(AlertCandidate {
                            rule_id: "DNS_TUNNELING".to_string(),
                            severity: Severity::Warn,
                            src_ip,
                            dst_ip,
                            dst_port,
                            dedup_src_ip: src_ip,
                            title: "High-entropy DNS tunneling label".to_string(),
                            summary: format!(
                                "High entropy ({ent:.2}) subdomain label (len={}) in {}",
                                label.len(),
                                q.name
                            ),
                            timestamp_ns: ts_ns,
                            related_domain: Some(q.name.clone()),
                            flow_key: Some(flow),
                            beacon_eval: None,
                        });
                        break;
                    }
                }
            }
        }
    }
}
