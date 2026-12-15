use std::path::Path;

use rusqlite::{params, Connection};

use crate::storage::{AlertRecord, SinkCommand};

pub struct SqliteSink {
    conn: Connection,
}

impl SqliteSink {
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS alerts (
                 id INTEGER PRIMARY KEY,
                 rule_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 src_ip TEXT NOT NULL,
                 dst_ip TEXT NOT NULL,
                 dst_port INTEGER NOT NULL,
                 hit_count INTEGER NOT NULL,
                 first_seen_ns INTEGER NOT NULL,
                 last_seen_ns INTEGER NOT NULL,
                 title TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 storyboard_json TEXT NOT NULL,
                 evidence_pcap TEXT
             );",
        )?;
        Ok(Self { conn })
    }

    pub fn flush_batch(&mut self, commands: &[SinkCommand]) -> Result<usize, rusqlite::Error> {
        if commands.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let mut applied = 0usize;

        for cmd in commands {
            match cmd {
                SinkCommand::UpsertAlert(rec) => {
                    tx.execute(
                        "INSERT INTO alerts (
                            id, rule_id, severity, src_ip, dst_ip, dst_port,
                            hit_count, first_seen_ns, last_seen_ns, title, summary,
                            storyboard_json, evidence_pcap
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                         ON CONFLICT(id) DO UPDATE SET
                            severity = excluded.severity,
                            hit_count = excluded.hit_count,
                            last_seen_ns = excluded.last_seen_ns,
                            summary = excluded.summary,
                            storyboard_json = excluded.storyboard_json,
                            evidence_pcap = COALESCE(excluded.evidence_pcap, alerts.evidence_pcap)",
                        params![
                            i64::try_from(rec.alert_id).unwrap_or(i64::MAX),
                            rec.rule_id,
                            rec.severity.as_str(),
                            rec.src_ip.to_string(),
                            rec.dst_ip.to_string(),
                            i64::from(rec.dst_port),
                            i64::try_from(rec.hit_count).unwrap_or(i64::MAX),
                            rec.first_seen_ns,
                            rec.last_seen_ns,
                            rec.title,
                            rec.summary,
                            rec.storyboard_json,
                            rec.evidence_pcap,
                        ],
                    )?;
                    applied = applied.saturating_add(1);
                }
                SinkCommand::UpdateHit {
                    alert_id,
                    severity,
                    hit_count,
                    last_seen_ns,
                    summary_line,
                    storyboard_json,
                } => {
                    tx.execute(
                        "UPDATE alerts
                         SET severity = ?2, hit_count = ?3, last_seen_ns = ?4, summary = ?5, storyboard_json = ?6
                         WHERE id = ?1",
                        params![
                            i64::try_from(*alert_id).unwrap_or(i64::MAX),
                            severity.as_str(),
                            i64::try_from(*hit_count).unwrap_or(i64::MAX),
                            last_seen_ns,
                            summary_line,
                            storyboard_json,
                        ],
                    )?;
                    applied = applied.saturating_add(1);
                }
                SinkCommand::AttachEvidence {
                    alert_id,
                    evidence_pcap,
                    summary_line,
                    storyboard_json,
                } => {
                    tx.execute(
                        "UPDATE alerts
                         SET evidence_pcap = ?2, summary = ?3, storyboard_json = ?4
                         WHERE id = ?1",
                        params![
                            i64::try_from(*alert_id).unwrap_or(i64::MAX),
                            evidence_pcap,
                            summary_line,
                            storyboard_json,
                        ],
                    )?;
                    applied = applied.saturating_add(1);
                }
                SinkCommand::Flush(_) => {}
            }
        }

        tx.commit()?;
        Ok(applied)
    }

    pub fn load_all_alerts(path: &Path) -> Result<Vec<AlertRecord>, rusqlite::Error> {
        let conn = Connection::open(path)?;
        let mut stmt = conn.prepare(
            "SELECT id, rule_id, severity, src_ip, dst_ip, dst_port, hit_count,
                    first_seen_ns, last_seen_ns, title, summary, storyboard_json, evidence_pcap
             FROM alerts ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let sev_str: String = row.get(2)?;
            let severity = match sev_str.as_str() {
                "CRIT" | "CRITICAL" => crate::config::Severity::Critical,
                "WARN" => crate::config::Severity::Warn,
                _ => crate::config::Severity::Info,
            };
            let src_s: String = row.get(3)?;
            let dst_s: String = row.get(4)?;
            let src_ip = src_s
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let dst_ip = dst_s
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let id_i64: i64 = row.get(0)?;
            let port_i64: i64 = row.get(5)?;
            let hits_i64: i64 = row.get(6)?;

            Ok(AlertRecord {
                alert_id: u64::try_from(id_i64).unwrap_or(0),
                rule_id: row.get(1)?,
                severity,
                src_ip,
                dst_ip,
                dst_port: u16::try_from(port_i64).unwrap_or(0),
                hit_count: u64::try_from(hits_i64).unwrap_or(1),
                first_seen_ns: row.get(7)?,
                last_seen_ns: row.get(8)?,
                title: row.get(9)?,
                summary: row.get(10)?,
                storyboard_json: row.get(11)?,
                evidence_pcap: row.get(12)?,
            })
        })?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
}
