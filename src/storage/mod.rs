pub mod jsonl;
pub mod sqlite;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, RecvTimeoutError, Sender};
use serde::{Deserialize, Serialize};

use crate::config::Severity;
use crate::storage::jsonl::JsonlSink;
use crate::storage::sqlite::SqliteSink;

const STORAGE_CHANNEL_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub alert_id: u64,
    pub rule_id: String,
    pub severity: Severity,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub hit_count: u64,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
    pub title: String,
    pub summary: String,
    pub storyboard_json: String,
    pub evidence_pcap: Option<String>,
}

pub enum SinkCommand {
    UpsertAlert(AlertRecord),
    UpdateHit {
        alert_id: u64,
        severity: Severity,
        hit_count: u64,
        last_seen_ns: i64,
        summary_line: String,
        storyboard_json: String,
    },
    AttachEvidence {
        alert_id: u64,
        evidence_pcap: String,
        summary_line: String,
        storyboard_json: String,
    },
    Flush(Sender<()>),
}

pub struct StorageWriterConfig {
    pub sqlite_path: Option<PathBuf>,
    pub jsonl_path: Option<PathBuf>,
    pub batch_interval_ms: u64,
    pub webhook_url: Option<String>,
    pub webhook_min_severity: Severity,
}

pub struct StorageDispatcher {
    tx: Option<Sender<SinkCommand>>,
    handle: Option<JoinHandle<()>>,
    pub batch_flushes: Arc<AtomicU64>,
    pub committed_ops: Arc<AtomicU64>,
}

impl StorageDispatcher {
    pub fn start(cfg: StorageWriterConfig) -> Self {
        let (tx, rx) = bounded::<SinkCommand>(STORAGE_CHANNEL_CAPACITY);
        let batch_flushes = Arc::new(AtomicU64::new(0));
        let committed_ops = Arc::new(AtomicU64::new(0));

        let flushes_clone = Arc::clone(&batch_flushes);
        let ops_clone = Arc::clone(&committed_ops);

        let handle = thread::Builder::new()
            .name("pktwatch-storage".to_string())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let mut sqlite = cfg
                    .sqlite_path
                    .as_deref()
                    .and_then(|p| SqliteSink::open(p).ok());
                let mut jsonl = cfg
                    .jsonl_path
                    .as_deref()
                    .and_then(|p| JsonlSink::open(p).ok());

                let webhook_rt = cfg.webhook_url.as_ref().and_then(|_| {
                    tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(1)
                        .thread_stack_size(4 * 1024 * 1024)
                        .enable_all()
                        .build()
                        .ok()
                });
                let webhook_client = cfg.webhook_url.as_ref().map(|_| reqwest::Client::new());

                let interval = Duration::from_millis(cfg.batch_interval_ms.max(50));
                let mut next_flush = Instant::now() + interval;
                let mut pending: Vec<SinkCommand> = Vec::new();

                loop {
                    let now = Instant::now();
                    let wait = next_flush.saturating_duration_since(now);
                    match rx.recv_timeout(wait) {
                        Ok(SinkCommand::Flush(ack)) => {
                            Self::flush_all(
                                &mut pending,
                                sqlite.as_mut(),
                                jsonl.as_mut(),
                                &flushes_clone,
                                &ops_clone,
                            );
                            let _ = ack.send(());
                            next_flush = Instant::now() + interval;
                        }
                        Ok(cmd) => {
                            if let (
                                SinkCommand::UpsertAlert(rec),
                                Some(url),
                                Some(client),
                                Some(rt),
                            ) = (
                                &cmd,
                                cfg.webhook_url.as_ref(),
                                webhook_client.as_ref(),
                                webhook_rt.as_ref(),
                            ) {
                                if rec.severity >= cfg.webhook_min_severity {
                                    let url_owned = url.clone();
                                    let client_owned = client.clone();
                                    let rec_owned = rec.clone();
                                    rt.spawn(async move {
                                        let _ = client_owned
                                            .post(&url_owned)
                                            .timeout(Duration::from_secs(3))
                                            .json(&rec_owned)
                                            .send()
                                            .await;
                                    });
                                }
                            }
                            pending.push(cmd);
                            if Instant::now() >= next_flush {
                                Self::flush_all(
                                    &mut pending,
                                    sqlite.as_mut(),
                                    jsonl.as_mut(),
                                    &flushes_clone,
                                    &ops_clone,
                                );
                                next_flush = Instant::now() + interval;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {
                            Self::flush_all(
                                &mut pending,
                                sqlite.as_mut(),
                                jsonl.as_mut(),
                                &flushes_clone,
                                &ops_clone,
                            );
                            next_flush = Instant::now() + interval;
                        }
                        Err(RecvTimeoutError::Disconnected) => {
                            Self::flush_all(
                                &mut pending,
                                sqlite.as_mut(),
                                jsonl.as_mut(),
                                &flushes_clone,
                                &ops_clone,
                            );
                            break;
                        }
                    }
                }
            })
            .unwrap_or_else(|_| thread::spawn(|| {}));

        Self {
            tx: Some(tx),
            handle: Some(handle),
            batch_flushes,
            committed_ops,
        }
    }

    fn flush_all(
        pending: &mut Vec<SinkCommand>,
        sqlite: Option<&mut SqliteSink>,
        jsonl: Option<&mut JsonlSink>,
        batch_flushes: &AtomicU64,
        committed_ops: &AtomicU64,
    ) {
        if pending.is_empty() {
            return;
        }
        if let Some(sql) = sqlite {
            if let Ok(n) = sql.flush_batch(pending) {
                committed_ops.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
            }
        }
        if let Some(jl) = jsonl {
            let _ = jl.write_batch(pending);
        }
        batch_flushes.fetch_add(1, Ordering::Relaxed);
        pending.clear();
    }

    pub fn send(&self, cmd: SinkCommand) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(cmd);
        }
    }

    pub fn flush_blocking(&self) {
        if let Some(tx) = &self.tx {
            let (ack_tx, ack_rx) = bounded(1);
            if tx.send(SinkCommand::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    pub fn shutdown(mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for StorageDispatcher {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
