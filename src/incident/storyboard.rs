use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::attribution::ProcessInfo;
use crate::config::Severity;
use crate::decode::pqc::PqcAuditStatus;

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
}
