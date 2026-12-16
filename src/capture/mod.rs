#[cfg(feature = "live-capture")]
pub mod live;
pub mod offline;
pub mod ring_buffer;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender, TrySendError};
use serde::{Deserialize, Serialize};

pub const PACKET_CHANNEL_CAPACITY: usize = 8192;
pub const MERGE_REORDER_WINDOW_NS: i64 = 25_000_000;
pub const MERGE_REORDER_MAX_PACKETS: usize = 512;
const CAPTURE_WORKER_STACK_BYTES: usize = 4 * 1024 * 1024;

#[cfg(target_os = "windows")]
static NPCAP_DLL_DIR_INIT: std::sync::Once = std::sync::Once::new();
#[cfg(target_os = "windows")]
static WINDOWS_DLL_PROBE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "windows")]
pub(crate) fn ensure_windows_npcap_dll_dir() {
    NPCAP_DLL_DIR_INIT.call_once(|| {
        use std::path::Path;
        use windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW;

        let npcap_dir = Path::new(r"C:\Windows\System32\Npcap");
        if npcap_dir.is_dir() {
            let wide_dir: Vec<u16> = r"C:\Windows\System32\Npcap"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `wide_dir` is nul-terminated UTF-16 and runs inside `Once` before concurrent probes.
            unsafe {
                let _ = SetDllDirectoryW(wide_dir.as_ptr());
            }
        }
    });
}

#[cfg(target_os = "windows")]
pub(crate) fn probe_windows_dll(dll_name: &str) -> bool {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

    ensure_windows_npcap_dll_dir();
    let _guard = WINDOWS_DLL_PROBE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let wide: Vec<u16> = dll_name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is nul-terminated UTF-16 and loader probing is serialized by `WINDOWS_DLL_PROBE_LOCK`.
    let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
    if !handle.is_null() {
        // SAFETY: `handle` is non-null module handle returned by `LoadLibraryW`.
        unsafe {
            let _ = FreeLibrary(handle);
        }
        true
    } else {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub interface: Option<String>,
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
    #[error("Npcap runtime unavailable: {0}")]
    NpcapUnavailable(String),
    #[error("no suitable live capture interface found")]
    NoInterfaceAvailable,
    #[error("invalid interface specification: {0}")]
    InvalidInterface(String),
    #[error("invalid timestamp overflow")]
    TimestampOverflow,
}

pub trait PacketSource: Send {
    fn link_type(&self) -> LinkType;
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError>;
    fn take_dropped_packets(&mut self) -> u64 {
        0
    }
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

/// Merges multiple `PacketSource` readers through a bounded channel and bounded
/// timestamp-reorder window, assigning globally monotonic `RawPacket.index` values.
pub struct MergedPacketSource {
    primary_link_type: LinkType,
    rx: Option<Receiver<Result<RawPacket, CaptureError>>>,
    reorder_buf: BTreeMap<(i64, u64), RawPacket>,
    max_seen_ts_ns: Option<i64>,
    arrival_seq: u64,
    next_global_index: u64,
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
    channel_closed: bool,
    dropped_packets: Arc<AtomicU64>,
}

impl MergedPacketSource {
    pub fn new(
        sources: Vec<Box<dyn PacketSource>>,
        stop: Arc<AtomicBool>,
        policy: BackpressurePolicy,
    ) -> Self {
        let primary_link_type = sources
            .first()
            .map(|s| s.link_type())
            .unwrap_or(LinkType::Ethernet);
        let (tx, rx) = bounded::<Result<RawPacket, CaptureError>>(PACKET_CHANNEL_CAPACITY);
        let dropped_packets = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::with_capacity(sources.len());

        for (idx, mut source) in sources.into_iter().enumerate() {
            let tx_clone = tx.clone();
            let stop_clone = Arc::clone(&stop);
            let dropped_clone = Arc::clone(&dropped_packets);
            let handle_res = thread::Builder::new()
                .name(format!("pktwatch-iface-{idx}"))
                .stack_size(CAPTURE_WORKER_STACK_BYTES)
                .spawn(move || {
                    while !stop_clone.load(Ordering::Relaxed) {
                        match source.next_packet() {
                            Ok(Some(pkt)) => match policy {
                                BackpressurePolicy::DropAndCount => {
                                    match tx_clone.try_send(Ok(pkt)) {
                                        Ok(()) => {}
                                        Err(TrySendError::Full(_)) => {
                                            dropped_clone.fetch_add(1, Ordering::Relaxed);
                                        }
                                        Err(TrySendError::Disconnected(_)) => break,
                                    }
                                }
                                BackpressurePolicy::Block => {
                                    if tx_clone.send(Ok(pkt)).is_err() {
                                        break;
                                    }
                                }
                            },
                            Ok(None) => break,
                            Err(err) => {
                                let _ = tx_clone.send(Err(err));
                                break;
                            }
                        }
                    }
                    let extra = source.take_dropped_packets();
                    if extra > 0 {
                        dropped_clone.fetch_add(extra, Ordering::Relaxed);
                    }
                });
            if let Ok(h) = handle_res {
                handles.push(h);
            }
        }
        drop(tx);

        Self {
            primary_link_type,
            rx: Some(rx),
            reorder_buf: BTreeMap::new(),
            max_seen_ts_ns: None,
            arrival_seq: 0,
            next_global_index: 0,
            stop,
            handles,
            channel_closed: false,
            dropped_packets,
        }
    }

    fn pop_next_ordered(&mut self) -> Option<RawPacket> {
        let (_, mut pkt) = self.reorder_buf.pop_first()?;
        pkt.index = self.next_global_index;
        self.next_global_index = self.next_global_index.saturating_add(1);
        Some(pkt)
    }
}

impl PacketSource for MergedPacketSource {
    fn link_type(&self) -> LinkType {
        self.primary_link_type
    }

    fn take_dropped_packets(&mut self) -> u64 {
        self.dropped_packets.swap(0, Ordering::Relaxed)
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        loop {
            if self.reorder_buf.len() >= MERGE_REORDER_MAX_PACKETS {
                if let Some(pkt) = self.pop_next_ordered() {
                    return Ok(Some(pkt));
                }
            }

            if let (Some((&(oldest_ts, _), _)), Some(max_ts)) =
                (self.reorder_buf.first_key_value(), self.max_seen_ts_ns)
            {
                if max_ts.saturating_sub(oldest_ts) >= MERGE_REORDER_WINDOW_NS {
                    if let Some(pkt) = self.pop_next_ordered() {
                        return Ok(Some(pkt));
                    }
                }
            }

            if self.channel_closed || self.stop.load(Ordering::Relaxed) {
                return Ok(self.pop_next_ordered());
            }

            let Some(rx) = &self.rx else {
                self.channel_closed = true;
                return Ok(self.pop_next_ordered());
            };

            match rx.recv_timeout(Duration::from_millis(25)) {
                Ok(Ok(pkt)) => {
                    self.max_seen_ts_ns = Some(
                        self.max_seen_ts_ns
                            .map_or(pkt.timestamp_ns, |m| m.max(pkt.timestamp_ns)),
                    );
                    let seq = self.arrival_seq;
                    self.arrival_seq = self.arrival_seq.saturating_add(1);
                    self.reorder_buf.insert((pkt.timestamp_ns, seq), pkt);
                }
                Ok(Err(err)) => return Err(err),
                Err(RecvTimeoutError::Timeout) => {
                    if let Some(pkt) = self.pop_next_ordered() {
                        return Ok(Some(pkt));
                    }
                    if self.stop.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.channel_closed = true;
                }
            }
        }
    }
}

impl Drop for MergedPacketSource {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.rx.take();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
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
        .stack_size(CAPTURE_WORKER_STACK_BYTES)
        .spawn(move || {
            let result = (|| -> Result<(), CaptureError> {
                while !stop.load(Ordering::Relaxed) {
                    let pkt_opt = source.next_packet()?;
                    let extra_drops = source.take_dropped_packets();
                    if extra_drops > 0 {
                        stats
                            .dropped_packets
                            .fetch_add(extra_drops, Ordering::Relaxed);
                    }
                    match pkt_opt {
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
            })();
            let extra_drops = source.take_dropped_packets();
            if extra_drops > 0 {
                stats
                    .dropped_packets
                    .fetch_add(extra_drops, Ordering::Relaxed);
            }
            result
        })
        .unwrap_or_else(|e| {
            let _ = e;
            thread::spawn(|| Ok(()))
        })
}
