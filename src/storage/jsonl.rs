use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::storage::SinkCommand;

pub struct JsonlSink {
    writer: BufWriter<File>,
}

impl JsonlSink {
    pub fn open(path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
        })
    }

    pub fn write_batch(&mut self, commands: &[SinkCommand]) -> Result<(), std::io::Error> {
        for cmd in commands {
            match cmd {
                SinkCommand::UpsertAlert(rec) => {
                    if let Ok(line) = serde_json::to_string(rec) {
                        writeln!(self.writer, "{line}")?;
                    }
                }
                SinkCommand::AttachEvidence {
                    alert_id,
                    evidence_pcap,
                    summary_line,
                    ..
                } => {
                    let obj = serde_json::json!({
                        "event": "evidence_attached",
                        "alert_id": alert_id,
                        "evidence_pcap": evidence_pcap,
                        "summary": summary_line,
                    });
                    writeln!(self.writer, "{obj}")?;
                }
                SinkCommand::UpdateHit {
                    alert_id,
                    hit_count,
                    last_seen_ns,
                    ..
                } => {
                    let obj = serde_json::json!({
                        "event": "alert_deduplicated",
                        "alert_id": alert_id,
                        "hit_count": hit_count,
                        "last_seen_ns": last_seen_ns,
                    });
                    writeln!(self.writer, "{obj}")?;
                }
                SinkCommand::Flush(_) => {}
            }
        }
        self.writer.flush()
    }
}
