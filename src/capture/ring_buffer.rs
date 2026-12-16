use std::collections::VecDeque;

use super::RawPacket;

pub const DEFAULT_RING_MAX_AGE_NS: i64 = 60 * 1_000_000_000;
pub const DEFAULT_RING_MAX_BYTES: usize = 50 * 1024 * 1024;

#[derive(Debug)]
pub struct RingBuffer {
    packets: VecDeque<RawPacket>,
    max_age_ns: i64,
    max_bytes: usize,
    current_bytes: usize,
    newest_ts_ns: i64,
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_RING_MAX_AGE_NS, DEFAULT_RING_MAX_BYTES)
    }
}

impl RingBuffer {
    pub fn new(max_age_ns: i64, max_bytes: usize) -> Self {
        Self {
            packets: VecDeque::new(),
            max_age_ns: max_age_ns.max(0),
            max_bytes,
            current_bytes: 0,
            newest_ts_ns: i64::MIN,
        }
    }

    pub fn push(&mut self, pkt: RawPacket) -> bool {
        let pkt_bytes = pkt.data.len();
        if pkt_bytes > self.max_bytes {
            return false;
        }

        if self.packets.is_empty() || pkt.timestamp_ns > self.newest_ts_ns {
            self.newest_ts_ns = pkt.timestamp_ns;
        }

        self.current_bytes = self.current_bytes.saturating_add(pkt_bytes);
        self.packets.push_back(pkt);

        self.evict();
        true
    }

    fn evict(&mut self) {
        while let Some(front) = self.packets.front() {
            let age_exceeded =
                self.newest_ts_ns.saturating_sub(front.timestamp_ns) > self.max_age_ns;
            let bytes_exceeded = self.current_bytes > self.max_bytes;
            if age_exceeded || bytes_exceeded {
                if let Some(removed) = self.packets.pop_front() {
                    self.current_bytes = self.current_bytes.saturating_sub(removed.data.len());
                }
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn max_age_ns(&self) -> i64 {
        self.max_age_ns
    }

    pub fn snapshot_window<F>(
        &self,
        from_ts_ns: i64,
        to_ts_ns: i64,
        mut predicate: F,
    ) -> Vec<RawPacket>
    where
        F: FnMut(&RawPacket) -> bool,
    {
        self.packets
            .iter()
            .filter(|p| p.timestamp_ns >= from_ts_ns && p.timestamp_ns <= to_ts_ns && predicate(p))
            .cloned()
            .collect()
    }
}
