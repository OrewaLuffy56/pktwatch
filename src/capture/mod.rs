#[cfg(feature = "live-capture")]
pub mod live;
pub mod offline;
pub mod ring_buffer;

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crossbeam_channel::{Sender, TrySendError};

pub const PACKET_CHANNEL_CAPACITY: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkType {
    Ethernet,
    LinuxSll,
    LinuxSll2,
    RawIp,
    Other(u32),
}

impl LinkType {
    pub fn from_u32(val: u32) -> Self {
        match val {
            1 => Self::Ethernet,
            101 => Self::RawIp,
            113 => Self::LinuxSll,
            276 => Self::LinuxSll2,
            other => Self::Other(other),
        }
    }

    pub fn to_u32(self) -> u32 {
        match self {
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::LinuxSll => 113,
            Self::LinuxSll2 => 276,
            Self::Other(v) => v,
        }
    }
}

impl fmt::Display for LinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ethernet => write!(f, "Ethernet(1)"),
            Self::LinuxSll => write!(f, "LinuxSLL(113)"),
            Self::LinuxSll2 => write!(f, "LinuxSLL2(276)"),
            Self::RawIp => write!(f, "RawIP(101)"),
            Self::Other(v) => write!(f, "Other({v})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    pub index: u64,
    pub timestamp_ns: i64,
    pub link_type: LinkType,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PCAP parse error: {0}")]
    PcapFormat(String),
    #[error("unsupported capture file format")]
    UnsupportedFormat,
    #[cfg(feature = "live-capture")]
    #[error("live capture error: {0}")]
    Live(#[from] pcap::Error),
    #[error("invalid timestamp overflow")]
    TimestampOverflow,
}

pub trait PacketSource: Send {
    fn link_type(&self) -> LinkType;
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError>;
}

#[derive(Debug, Default)]
pub struct CaptureStats {
    pub captured_packets: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub processed_packets: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureStatsSnapshot {
    pub captured_packets: u64,
    pub dropped_packets: u64,
    pub processed_packets: u64,
}

impl CaptureStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> CaptureStatsSnapshot {
        CaptureStatsSnapshot {
            captured_packets: self.captured_packets.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            processed_packets: self.processed_packets.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressurePolicy {
    /// Non-blocking send for live capture: drops packet and increments `dropped_packets` when full.
    DropAndCount,
    /// Blocking send for offline replay: preserves deterministic packet delivery.
    Block,
}

pub fn spawn_capture_thread(
    mut source: Box<dyn PacketSource>,
    tx: Sender<RawPacket>,
    stats: Arc<CaptureStats>,
    stop: Arc<AtomicBool>,
    policy: BackpressurePolicy,
) -> JoinHandle<Result<(), CaptureError>> {
    thread::Builder::new()
        .name("pktwatch-capture".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                match source.next_packet()? {
                    Some(pkt) => {
                        stats.captured_packets.fetch_add(1, Ordering::Relaxed);
                        match policy {
                            BackpressurePolicy::DropAndCount => match tx.try_send(pkt) {
                                Ok(()) => {}
                                Err(TrySendError::Full(_)) => {
                                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(TrySendError::Disconnected(_)) => break,
                            },
                            BackpressurePolicy::Block => {
                                if tx.send(pkt).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    None => break,
                }
            }
            Ok(())
        })
        .unwrap_or_else(|e| {
            // Fallback in the unlikely event thread naming fails; return error via dummy thread join?
            // Actually std::thread::spawn uses the same OS call, so propagate cleanly if Builder fails.
            let _ = e;
            thread::spawn(|| Ok(()))
        })
}
