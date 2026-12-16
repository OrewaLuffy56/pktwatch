use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::attribution::ProcessInfo;
use crate::config::Severity;
use crate::decode::pqc::PqcAuditStatus;
use crate::incident::TrackedFlow;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentStoryboard {
    pub alert_id: u64,
    pub rule_id: String,
    pub severity: Severity,
    pub hit_count: u64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
    pub title: String,
    pub alert_summary: String,
    #[serde(default)]
    pub process: Option<ProcessInfo>,
    pub dns_domain: Option<String>,
    pub tls_sni: Option<String>,
    pub tls_version: Option<String>,
    pub ja4: Option<String>,
    pub pqc_status: Option<PqcAuditStatus>,
    pub hrr_seen: Option<bool>,
    pub flow_packets: u64,
    pub flow_bytes: u64,
    pub beacon_samples: Option<usize>,
    pub beacon_avg_bytes: Option<f64>,
    pub beacon_score: Option<f64>,
    pub evidence_pcap: Option<String>,
    pub summary_line: String,
}

/// Strictly escapes DOT quoted/record label metacharacters (`"`, `\`, `<`, `>`, `{`, `}`, `|`, control chars)
/// so untrusted network fields (SNI, DNS domains, process cmdline) cannot break DOT syntax or inject attributes.
pub fn escape_dot_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(8));
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\<"),
            '>' => out.push_str("\\>"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '|' => out.push_str("\\|"),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn dot_lines(lines: &[String]) -> String {
    lines
        .iter()
        .map(|l| escape_dot_label(l))
        .collect::<Vec<_>>()
        .join("\\n")
}

fn pqc_dot_color(status: Option<PqcAuditStatus>) -> &'static str {
    match status {
        Some(PqcAuditStatus::PqcProtected) => "#a6e3a1",
        Some(PqcAuditStatus::PqcDowngrade) => "#fab387",
        Some(PqcAuditStatus::ClassicalOnly) => "#f9e2af",
        Some(PqcAuditStatus::ObsoleteDraftPqc) => "#f38ba8",
        Some(PqcAuditStatus::Pending) | None => "#89b4fa",
    }
}

fn severity_dot_color(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "#f38ba8",
        Severity::Warn => "#f9e2af",
        Severity::Info => "#89dceb",
    }
}

impl IncidentStoryboard {
    pub fn render_summary_line(&mut self) {
        let mut parts: Vec<String> = Vec::new();

        if let Some(proc) = &self.process {
            parts.push(format!("PID {} ({})", proc.pid, proc.comm));
        }

        if let Some(domain) = &self.dns_domain {
            parts.push(format!("DNS {domain}"));
        }

        if self.tls_sni.is_some()
            || self.ja4.is_some()
            || self.pqc_status.is_some()
            || self.tls_version.is_some()
        {
            let ver = self.tls_version.as_deref().unwrap_or("TLS");
            let mut tls_meta = Vec::new();
            if let Some(sni) = &self.tls_sni {
                tls_meta.push(format!("SNI: {sni}"));
            }
            if let Some(ja4) = &self.ja4 {
                tls_meta.push(format!("JA4: {ja4}"));
            }
            if let Some(pqc) = &self.pqc_status {
                tls_meta.push(format!("PQC: {pqc}"));
            }
            if self.hrr_seen == Some(true) {
                tls_meta.push("HRR".to_string());
            }
            parts.push(format!("{ver} ({})", tls_meta.join(" | ")));
        }

        if let (Some(samples), Some(avg_b), Some(score)) = (
            self.beacon_samples,
            self.beacon_avg_bytes,
            self.beacon_score,
        ) {
            parts.push(format!(
                "{samples} periodic ~{avg_b:.0}B beacons (score {score:.2})"
            ));
        } else {
            parts.push(format!("{} ({})", self.rule_id, self.alert_summary));
        }

        if let Some(ev) = &self.evidence_pcap {
            parts.push(format!("Evidence: {ev}"));
        }

        self.summary_line = format!("[{}] {}", self.severity, parts.join(" -> "));
    }

    pub fn attach_evidence(&mut self, path: String) {
        self.evidence_pcap = Some(path);
        self.render_summary_line();
    }

    pub fn to_dot(&self) -> String {
        let mut dot = String::new();
        dot.push_str("digraph pktwatch_incident {\n");
        dot.push_str("  rankdir=LR;\n");
        dot.push_str("  bgcolor=\"#1e1e2e\";\n");
        dot.push_str("  node [shape=box, style=\"rounded,filled\", fontname=\"monospace\", fillcolor=\"#313244\", color=\"#89b4fa\", fontcolor=\"#cdd6f4\"];\n");
        dot.push_str(
            "  edge [color=\"#6c7086\", fontcolor=\"#a6adc8\", fontname=\"monospace\"];\n",
        );

        let proc_label = match &self.process {
            Some(p) => dot_lines(&[
                "Process".to_string(),
                format!("PID {} ({})", p.pid, p.comm),
                p.exe_path.clone().unwrap_or_else(|| "-".to_string()),
            ]),
            None => "Process\\nunknown / offline".to_string(),
        };
        let src_label = if self.src_ip.is_unspecified() && self.dst_ip.is_unspecified() {
            dot_lines(&["Source".to_string(), "Link Layer (L2)".to_string()])
        } else {
            dot_lines(&["Source".to_string(), self.src_ip.to_string()])
        };
        let dst_label = if self.dst_ip.is_unspecified() && self.dst_port == 0 {
            dot_lines(&["Target".to_string(), format!("L2 Frame ({})", self.rule_id)])
        } else {
            dot_lines(&[
                "Destination".to_string(),
                format!("{}:{}", self.dst_ip, self.dst_port),
                format!("DNS: {}", self.dns_domain.as_deref().unwrap_or("-")),
            ])
        };
        let tls_color = pqc_dot_color(self.pqc_status);
        let tls_label = dot_lines(&[
            "TLS / PQC".to_string(),
            format!("SNI: {}", self.tls_sni.as_deref().unwrap_or("-")),
            format!("JA4: {}", self.ja4.as_deref().unwrap_or("-")),
            format!(
                "Posture: {} | HRR: {}",
                self.pqc_status
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                self.hrr_seen
                    .map(|h| if h { "yes" } else { "no" })
                    .unwrap_or("-")
            ),
        ]);
        let sev_color = severity_dot_color(self.severity);
        let alert_label = dot_lines(&[
            format!("[{}] {} (#{})", self.severity, self.rule_id, self.alert_id),
            self.title.clone(),
            format!("hits={}", self.hit_count),
        ]);

        dot.push_str(&format!(
            "  proc [label=\"{proc_label}\", color=\"#a6e3a1\"];\n"
        ));
        dot.push_str(&format!("  src [label=\"{src_label}\"];\n"));
        dot.push_str(&format!(
            "  tls [label=\"{tls_label}\", color=\"{tls_color}\"];\n"
        ));
        dot.push_str(&format!("  dst [label=\"{dst_label}\"];\n"));
        dot.push_str(&format!(
            "  alert [label=\"{alert_label}\", color=\"{sev_color}\"];\n"
        ));

        let flow_edge = escape_dot_label(&format!(
            "{} pkts / {} B",
            self.flow_packets, self.flow_bytes
        ));
        dot.push_str("  proc -> src [label=\"socket\"];\n");
        dot.push_str(&format!("  src -> tls [label=\"{flow_edge}\"];\n"));
        dot.push_str("  tls -> dst [label=\"network\"];\n");
        dot.push_str("  dst -> alert [label=\"triggered\"];\n");

        if let Some(ev) = &self.evidence_pcap {
            let ev_label = dot_lines(&["Evidence".to_string(), ev.clone()]);
            dot.push_str(&format!(
                "  evidence [label=\"{ev_label}\", color=\"#a6e3a1\"];\n"
            ));
            dot.push_str("  alert -> evidence [label=\"sliced\"];\n");
        }

        dot.push_str("}\n");
        dot
    }
}

impl TrackedFlow {
    pub fn to_dot(&self) -> String {
        let mut dot = String::new();
        dot.push_str("digraph pktwatch_flow {\n");
        dot.push_str("  rankdir=LR;\n");
        dot.push_str("  bgcolor=\"#1e1e2e\";\n");
        dot.push_str("  node [shape=box, style=\"rounded,filled\", fontname=\"monospace\", fillcolor=\"#313244\", color=\"#89b4fa\", fontcolor=\"#cdd6f4\"];\n");
        dot.push_str(
            "  edge [color=\"#6c7086\", fontcolor=\"#a6adc8\", fontname=\"monospace\"];\n",
        );

        let proc_label = match &self.process {
            Some(p) => dot_lines(&[
                "Process".to_string(),
                format!("PID {} ({})", p.pid, p.comm),
                p.exe_path.clone().unwrap_or_else(|| "-".to_string()),
            ]),
            None => "Process\\nunknown / offline".to_string(),
        };
        let src_label = dot_lines(&[
            "Client".to_string(),
            format!("{}:{}", self.client_ip, self.client_port),
            format!("NIC: {}", self.interface.as_deref().unwrap_or("-")),
        ]);
        let dst_label = dot_lines(&[
            "Remote".to_string(),
            format!(
                "{}:{} ({})",
                self.server_ip,
                self.server_port,
                self.service_name.as_deref().unwrap_or("-")
            ),
            format!(
                "ASN: {} | Geo: {}",
                self.asn_info.as_deref().unwrap_or("-"),
                self.country.as_deref().unwrap_or("-")
            ),
        ]);
        let tls_color = pqc_dot_color(self.pqc_status);
        let tls_label = dot_lines(&[
            format!("{} Session", self.proto),
            format!("SNI: {}", self.sni.as_deref().unwrap_or("-")),
            format!("JA4: {}", self.ja4.as_deref().unwrap_or("-")),
            format!(
                "PQC: {}",
                self.pqc_status
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ),
        ]);

        let flags_summary = escape_dot_label(&format!(
            "{} | {} pkts / {} B | retx={} dupack={} ooo={} zwin={}",
            self.proto,
            self.packets,
            self.bytes,
            self.retransmissions,
            self.duplicate_acks,
            self.out_of_order,
            self.zero_window_stalls
        ));

        dot.push_str(&format!(
            "  proc [label=\"{proc_label}\", color=\"#a6e3a1\"];\n"
        ));
        dot.push_str(&format!("  src [label=\"{src_label}\"];\n"));
        dot.push_str(&format!(
            "  tls [label=\"{tls_label}\", color=\"{tls_color}\"];\n"
        ));
        dot.push_str(&format!("  dst [label=\"{dst_label}\"];\n"));

        dot.push_str("  proc -> src [label=\"socket\"];\n");
        dot.push_str(&format!("  src -> tls [label=\"{flags_summary}\"];\n"));
        let display_rtt = self.srtt_ns.or(self.rtt_ns);
        if let Some(rtt) = display_rtt {
            let rtt_ms = (rtt as f64) / 1_000_000.0;
            dot.push_str(&format!("  tls -> dst [label=\"RTT {rtt_ms:.2}ms\"];\n"));
        } else {
            dot.push_str("  tls -> dst [label=\"transport\"];\n");
        }
        dot.push_str("}\n");
        dot
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn dot_export_strictly_escapes_injection_characters() {
        let evil = "evil\"]; hacked -> pwned; <tag> {rec|field} \\slash\nline2";
        let escaped = escape_dot_label(evil);
        assert!(!escaped.contains('"') || escaped.contains("\\\""));
        assert!(!escaped.contains('\n'));
        assert!(escaped.contains("\\\""));
        assert!(escaped.contains("\\\\"));
        assert!(escaped.contains("\\<"));
        assert!(escaped.contains("\\>"));
        assert!(escaped.contains("\\{"));
        assert!(escaped.contains("\\}"));
        assert!(escaped.contains("\\|"));

        let flow = TrackedFlow {
            client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)),
            client_port: 51001,
            server_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            server_port: 443,
            proto: "TCP".to_string(),
            packets: 10,
            bytes: 1200,
            first_seen_ns: 1_000,
            last_seen_ns: 2_000,
            process: Some(ProcessInfo {
                pid: 42,
                uid: 1000,
                comm: "curl\"<script>".to_string(),
                exe_path: Some("/usr/bin/curl".to_string()),
                cmdline: None,
            }),
            sni: Some(evil.to_string()),
            ja4: Some("t13d_abc_def".to_string()),
            pqc_status: Some(PqcAuditStatus::PqcProtected),
            rtt_ns: Some(2_500_000),
            srtt_ns: Some(2_600_000),
            rtt_jitter_ns: Some(400_000),
            retransmissions: 1,
            duplicate_acks: 0,
            out_of_order: 0,
            zero_window_stalls: 0,
            service_name: Some("https".to_string()),
            asn_info: Some("AS15133 Edgecast".to_string()),
            country: Some("US".to_string()),
            interface: Some("eth0".to_string()),
        };

        let dot = flow.to_dot();
        assert!(dot.starts_with("digraph pktwatch_flow {"));
        assert!(dot.ends_with("}\n"));
        assert!(!dot.contains("]; hacked -> pwned;"));
        assert!(dot.contains("\\\"]; hacked -\\> pwned; \\<tag\\> \\{rec\\|field\\}"));
    }

    #[test]
    fn l2_alert_to_dot_never_prints_zero_ip_port() {
        let mut sb = IncidentStoryboard {
            alert_id: 7,
            rule_id: "BASELINE_NEW_MAC".to_string(),
            severity: Severity::Info,
            hit_count: 1,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 29, 71)),
            dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dst_port: 0,
            first_seen_ns: 1_000,
            last_seen_ns: 2_000,
            title: "New LAN MAC observed".to_string(),
            alert_summary: "first-seen MAC".to_string(),
            process: None,
            dns_domain: None,
            tls_sni: None,
            tls_version: None,
            ja4: None,
            pqc_status: None,
            hrr_seen: None,
            flow_packets: 1,
            flow_bytes: 42,
            beacon_samples: None,
            beacon_avg_bytes: None,
            beacon_score: None,
            evidence_pcap: None,
            summary_line: String::new(),
        };
        sb.render_summary_line();
        let dot = sb.to_dot();
        assert!(dot.contains("L2 Frame (BASELINE_NEW_MAC)"));
        assert!(!dot.contains("0.0.0.0:0"));
    }
}
