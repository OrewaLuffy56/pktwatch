use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::decode::TcpMeta;
use crate::incident::topology::is_known_service_port;

pub const DEFAULT_MAX_FLOWS: usize = 10_000;
pub const DEFAULT_MAX_STREAM_BYTES: usize = 16 * 1024;
pub const DEFAULT_IDLE_TIMEOUT_NS: i64 = 60 * 1_000_000_000;
const MAX_OOO_SEGMENTS_PER_FLOW: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowKey {
    pub fn reverse(self) -> Self {
        Self {
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpHealthEvents {
    pub retransmission: bool,
    pub duplicate_ack: bool,
    pub out_of_order: bool,
    pub zero_window: bool,
    pub keep_alive: bool,
    pub handshake_rtt_ns: Option<i64>,
    pub srtt_ns: Option<i64>,
    pub rtt_jitter_ns: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct TcpIngestOutcome {
    pub health: TcpHealthEvents,
    pub contiguous_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct StreamState {
    next_seq: Option<u32>,
    buffer: Vec<u8>,
    ooo_segments: BTreeMap<u32, Vec<u8>>,
    ooo_bytes: usize,
    total_buffered_bytes: usize,
    last_ack: Option<u32>,
    last_window: Option<u16>,
    last_ack_seq: Option<u32>,
    is_outbound_client: Option<bool>,
    pending_keep_alive_reply: bool,
    fin_or_rst_seen: bool,
    pending_syn: Option<(u32, i64)>,
    pending_data_rtt: Option<(u32, i64)>,
    handshake_rtt_ns: Option<i64>,
    rtt_samples: u32,
    srtt_ns: Option<i64>,
    rttvar_ns: Option<i64>,
    last_seen_ns: i64,
    gen: u64,
    retransmissions: u64,
    duplicate_acks: u64,
    out_of_order_count: u64,
}

impl StreamState {
    fn new(ts_ns: i64, gen: u64) -> Self {
        Self {
            next_seq: None,
            buffer: Vec::new(),
            ooo_segments: BTreeMap::new(),
            ooo_bytes: 0,
            total_buffered_bytes: 0,
            last_ack: None,
            last_window: None,
            last_ack_seq: None,
            is_outbound_client: None,
            pending_keep_alive_reply: false,
            fin_or_rst_seen: false,
            pending_syn: None,
            pending_data_rtt: None,
            handshake_rtt_ns: None,
            rtt_samples: 0,
            srtt_ns: None,
            rttvar_ns: None,
            last_seen_ns: ts_ns,
            gen,
            retransmissions: 0,
            duplicate_acks: 0,
            out_of_order_count: 0,
        }
    }

    fn reset_for_new_syn(&mut self, isn: u32, ts_ns: i64, gen: u64) {
        self.next_seq = Some(isn.wrapping_add(1));
        self.buffer.clear();
        self.ooo_segments.clear();
        self.ooo_bytes = 0;
        self.total_buffered_bytes = 0;
        self.last_ack = None;
        self.last_window = None;
        self.last_ack_seq = None;
        self.pending_keep_alive_reply = false;
        self.fin_or_rst_seen = false;
        self.pending_syn = Some((isn, ts_ns));
        self.pending_data_rtt = None;
        self.handshake_rtt_ns = None;
        self.rtt_samples = 0;
        self.srtt_ns = None;
        self.rttvar_ns = None;
        self.last_seen_ns = ts_ns;
        self.gen = gen;
    }

    fn record_rtt_sample(&mut self, sample_ns: i64) {
        if self.rtt_samples == 0 {
            self.srtt_ns = Some(sample_ns);
            self.rttvar_ns = None;
            self.rtt_samples = 1;
        } else {
            let prev_srtt = self.srtt_ns.unwrap_or(sample_ns);
            let prev_var = self.rttvar_ns.unwrap_or(0);
            let diff = sample_ns.saturating_sub(prev_srtt).abs();
            // RFC 6298 EWMA integer approximation: rttvar = (3*rttvar + diff)/4, srtt = (7*srtt + sample)/8
            let new_var = prev_var.saturating_mul(3).saturating_add(diff) / 4;
            let new_srtt = prev_srtt.saturating_mul(7).saturating_add(sample_ns) / 8;
            self.srtt_ns = Some(new_srtt);
            self.rttvar_ns = Some(new_var);
            self.rtt_samples = self.rtt_samples.saturating_add(1);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReassemblerConfig {
    pub max_flows: usize,
    pub max_stream_bytes: usize,
    pub idle_timeout_ns: i64,
}

impl Default for ReassemblerConfig {
    fn default() -> Self {
        Self {
            max_flows: DEFAULT_MAX_FLOWS,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
            idle_timeout_ns: DEFAULT_IDLE_TIMEOUT_NS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReassemblyStats {
    pub active_flows: usize,
    pub evicted_flows: u64,
    pub total_retransmissions: u64,
    pub total_duplicate_acks: u64,
    pub total_out_of_order: u64,
}

pub struct TcpReassembler {
    config: ReassemblerConfig,
    flows: HashMap<FlowKey, StreamState>,
    lru_queue: VecDeque<(FlowKey, u64)>,
    local_ips: HashSet<IpAddr>,
    next_gen: u64,
    evicted_flows: u64,
    total_retransmissions: u64,
    total_duplicate_acks: u64,
    total_out_of_order: u64,
}

impl Default for TcpReassembler {
    fn default() -> Self {
        Self::new(ReassemblerConfig::default())
    }
}

impl TcpReassembler {
    pub fn new(config: ReassemblerConfig) -> Self {
        Self {
            config,
            flows: HashMap::new(),
            lru_queue: VecDeque::new(),
            local_ips: HashSet::new(),
            next_gen: 1,
            evicted_flows: 0,
            total_retransmissions: 0,
            total_duplicate_acks: 0,
            total_out_of_order: 0,
        }
    }

    pub fn set_local_ips(&mut self, local_ips: impl IntoIterator<Item = IpAddr>) {
        self.local_ips = local_ips.into_iter().collect();
    }

    fn is_local_ip(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || self.local_ips.contains(&ip)
    }

    fn determine_is_outbound(
        &self,
        key: FlowKey,
        tcp: &TcpMeta,
        current: Option<bool>,
        reverse: Option<bool>,
    ) -> bool {
        if tcp.flags.is_syn_only() {
            return true;
        }
        if tcp.flags.is_syn_ack() {
            return false;
        }
        if let Some(dir) = current {
            return dir;
        }
        if let Some(rev_dir) = reverse {
            return !rev_dir;
        }
        if !self.local_ips.is_empty() {
            let src_local = self.is_local_ip(key.src_ip);
            let dst_local = self.is_local_ip(key.dst_ip);
            if src_local && !dst_local {
                return true;
            }
            if dst_local && !src_local {
                return false;
            }
        }
        let src_svc = is_known_service_port(key.src_port);
        let dst_svc = is_known_service_port(key.dst_port);
        if dst_svc && !src_svc {
            return true;
        }
        if src_svc && !dst_svc {
            return false;
        }
        true
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);
        g
    }

    fn evict_for_insert(&mut self, now_ns: i64) {
        let target_len = self.config.max_flows.saturating_sub(1);

        while let Some((key, gen)) = self.lru_queue.front().copied() {
            let should_pop = match self.flows.get(&key) {
                Some(state) if state.gen == gen => {
                    let idle =
                        now_ns.saturating_sub(state.last_seen_ns) > self.config.idle_timeout_ns;
                    let need_space = self.flows.len() > target_len;
                    idle || need_space
                }
                _ => true, // stale queue entry
            };
            if should_pop {
                self.lru_queue.pop_front();
                if let Some(state) = self.flows.get(&key) {
                    if state.gen == gen {
                        self.flows.remove(&key);
                        self.evicted_flows = self.evicted_flows.saturating_add(1);
                    }
                }
            } else {
                break;
            }
        }

        while self.flows.len() > target_len {
            if let Some((key, gen)) = self.lru_queue.pop_front() {
                if let Some(state) = self.flows.get(&key) {
                    if state.gen == gen {
                        self.flows.remove(&key);
                        self.evicted_flows = self.evicted_flows.saturating_add(1);
                    }
                }
            } else {
                break;
            }
        }

        if self.lru_queue.len() > self.config.max_flows.saturating_mul(2).max(64) {
            self.compact_lru_queue();
        }
    }

    fn compact_lru_queue(&mut self) {
        let mut entries: Vec<(u64, FlowKey)> =
            self.flows.iter().map(|(k, v)| (v.gen, *k)).collect();
        entries.sort_unstable_by_key(|(gen, _)| *gen);
        self.lru_queue.clear();
        for (gen, key) in entries {
            self.lru_queue.push_back((key, gen));
        }
    }

    pub fn ingest(
        &mut self,
        key: FlowKey,
        tcp: &TcpMeta,
        payload: &[u8],
        ts_ns: i64,
    ) -> TcpHealthEvents {
        self.ingest_with_bytes(key, tcp, payload, ts_ns).health
    }

    pub fn ingest_with_bytes(
        &mut self,
        key: FlowKey,
        tcp: &TcpMeta,
        payload: &[u8],
        ts_ns: i64,
    ) -> TcpIngestOutcome {
        let mut events = TcpHealthEvents::default();
        let mut contiguous_bytes = Vec::new();
        let gen = self.alloc_gen();

        if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.config.max_flows {
                self.evict_for_insert(ts_ns);
            }
            if self.flows.len() < self.config.max_flows {
                self.flows.insert(key, StreamState::new(ts_ns, gen));
            } else {
                return TcpIngestOutcome {
                    health: events,
                    contiguous_bytes,
                };
            }
        }

        self.lru_queue.push_back((key, gen));

        let cur_dir = self.flows.get(&key).and_then(|s| s.is_outbound_client);
        let rev_dir = self
            .flows
            .get(&key.reverse())
            .and_then(|s| s.is_outbound_client);
        let is_outbound = self.determine_is_outbound(key, tcp, cur_dir, rev_dir);
        if let Some(state) = self.flows.get_mut(&key) {
            state.is_outbound_client = Some(is_outbound);
            state.last_seen_ns = ts_ns;
            state.gen = gen;
        }
        if let Some(rev_state) = self.flows.get_mut(&key.reverse()) {
            if tcp.flags.is_syn_only()
                || tcp.flags.is_syn_ack()
                || rev_state.is_outbound_client.is_none()
            {
                rev_state.is_outbound_client = Some(!is_outbound);
            }
        }

        if tcp.window == 0 && tcp.flags.ack && !tcp.flags.syn && !tcp.flags.rst {
            events.zero_window = true;
        }

        let is_pure_ctrl_ack = tcp.flags.ack && !tcp.flags.syn && !tcp.flags.fin && !tcp.flags.rst;

        // 1. Detect 0-byte or 1-byte TCP Keep-Alive probes BEFORE DupACK, RTT, and Retransmission checks
        let is_keep_alive_probe = is_pure_ctrl_ack
            && payload.len() <= 1
            && self
                .flows
                .get(&key)
                .and_then(|s| s.next_seq)
                .is_some_and(|next_seq| tcp.seq == next_seq.wrapping_sub(1));

        if is_keep_alive_probe {
            if let Some(state) = self.flows.get_mut(&key) {
                state.pending_keep_alive_reply = false;
                state.last_ack = Some(tcp.ack_num);
                state.last_window = Some(tcp.window);
                if payload.is_empty() {
                    state.last_ack_seq = Some(tcp.seq);
                }
            }
            events.keep_alive = true;
            if let Some(rev_state) = self.flows.get_mut(&key.reverse()) {
                rev_state.pending_keep_alive_reply = true;
            } else if self.flows.len() < self.config.max_flows {
                let rev_gen = self.alloc_gen();
                let mut rev = StreamState::new(ts_ns, rev_gen);
                rev.is_outbound_client = Some(!is_outbound);
                rev.pending_keep_alive_reply = true;
                self.flows.insert(key.reverse(), rev);
                self.lru_queue.push_back((key.reverse(), rev_gen));
            }
            return TcpIngestOutcome {
                health: events,
                contiguous_bytes,
            };
        }

        // 2. Check one-shot Keep-Alive reply ACK in opposite direction BEFORE DupACK & RTT checks
        let is_pure_zero_ack = is_pure_ctrl_ack && payload.is_empty();
        if let Some(state) = self.flows.get_mut(&key) {
            if state.pending_keep_alive_reply {
                let seq_ok = match state.next_seq {
                    Some(next_seq) => tcp.seq.wrapping_sub(next_seq) as i32 == 0,
                    None => state.last_ack_seq.is_none_or(|s| s == tcp.seq),
                };
                let ack_unchanged = state.last_ack.is_none_or(|a| a == tcp.ack_num);
                state.pending_keep_alive_reply = false;
                if is_pure_zero_ack && seq_ok && ack_unchanged {
                    state.last_ack = Some(tcp.ack_num);
                    state.last_window = Some(tcp.window);
                    state.last_ack_seq = Some(tcp.seq);
                    events.keep_alive = true;
                    return TcpIngestOutcome {
                        health: events,
                        contiguous_bytes,
                    };
                }
            }
        }

        // 3. Outbound-only RTT measurement:
        //    - SYN -> SYN-ACK handshake RTT
        //    - Outbound client->server data -> inbound server->client ACK
        let mut measured_hs_rtt_ns = None;
        let mut measured_srtt_ns = None;
        let mut measured_jitter_ns = None;
        if tcp.flags.is_syn_ack() {
            if let Some(rev_state) = self.flows.get_mut(&key.reverse()) {
                if let Some((syn_seq, syn_ts_ns)) = rev_state.pending_syn {
                    if tcp.ack_num == syn_seq.wrapping_add(1) && ts_ns >= syn_ts_ns {
                        let rtt = ts_ns.saturating_sub(syn_ts_ns);
                        rev_state.handshake_rtt_ns = Some(rtt);
                        rev_state.record_rtt_sample(rtt);
                        rev_state.pending_syn = None;
                        measured_hs_rtt_ns = Some(rtt);
                        measured_srtt_ns = rev_state.srtt_ns;
                        measured_jitter_ns = rev_state.rttvar_ns;
                    }
                }
            }
        } else if tcp.flags.ack && !tcp.flags.syn && !tcp.flags.rst {
            if let Some(rev_state) = self.flows.get_mut(&key.reverse()) {
                if rev_state.is_outbound_client == Some(true) {
                    if let Some((end_seq, sent_ts_ns)) = rev_state.pending_data_rtt {
                        if (tcp.ack_num.wrapping_sub(end_seq) as i32) >= 0 && ts_ns >= sent_ts_ns {
                            let rtt = ts_ns.saturating_sub(sent_ts_ns);
                            rev_state.record_rtt_sample(rtt);
                            rev_state.pending_data_rtt = None;
                            measured_srtt_ns = rev_state.srtt_ns;
                            measured_jitter_ns = rev_state.rttvar_ns;
                        }
                    }
                }
            }
        }

        let Some(state) = self.flows.get_mut(&key) else {
            return TcpIngestOutcome {
                health: events,
                contiguous_bytes,
            };
        };

        if let Some(hs_rtt) = measured_hs_rtt_ns {
            state.handshake_rtt_ns = Some(hs_rtt);
            events.handshake_rtt_ns = Some(hs_rtt);
        }
        if let Some(srtt) = measured_srtt_ns {
            events.srtt_ns = Some(srtt);
        }
        if let Some(jit) = measured_jitter_ns {
            events.rtt_jitter_ns = Some(jit);
        }

        if tcp.flags.syn {
            let should_reset = match state.next_seq {
                None => true,
                Some(expected) => state.fin_or_rst_seen || expected != tcp.seq.wrapping_add(1),
            };
            if should_reset {
                state.reset_for_new_syn(tcp.seq, ts_ns, gen);
            } else if tcp.flags.is_syn_only() && state.pending_syn.is_none() {
                state.pending_syn = Some((tcp.seq, ts_ns));
            }
        }

        if tcp.flags.fin || tcp.flags.rst {
            state.fin_or_rst_seen = true;
        }

        // Duplicate ACK tracking on pure ACKs
        if is_pure_zero_ack {
            if state.last_ack == Some(tcp.ack_num) && state.last_window == Some(tcp.window) {
                state.duplicate_acks = state.duplicate_acks.saturating_add(1);
                self.total_duplicate_acks = self.total_duplicate_acks.saturating_add(1);
                events.duplicate_ack = true;
            }
            state.last_ack = Some(tcp.ack_num);
            state.last_window = Some(tcp.window);
            state.last_ack_seq = Some(tcp.seq);
        } else if tcp.flags.ack {
            state.last_ack = Some(tcp.ack_num);
            state.last_window = Some(tcp.window);
            state.last_ack_seq = Some(tcp.seq);
        }

        if payload.is_empty() {
            return TcpIngestOutcome {
                health: events,
                contiguous_bytes,
            };
        }

        let next_seq = match state.next_seq {
            Some(seq) => seq,
            None => {
                state.next_seq = Some(tcp.seq);
                tcp.seq
            }
        };

        let seg_len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let diff = tcp.seq.wrapping_sub(next_seq) as i32;

        if diff == 0 {
            if is_outbound && state.pending_data_rtt.is_none() {
                state.pending_data_rtt = Some((tcp.seq.wrapping_add(seg_len_u32), ts_ns));
            }
            Self::append_bounded(state, payload, self.config.max_stream_bytes);
            contiguous_bytes.extend_from_slice(payload);
            state.next_seq = Some(next_seq.wrapping_add(seg_len_u32));
            Self::drain_ooo(state, self.config.max_stream_bytes, &mut contiguous_bytes);
        } else if diff < 0 {
            // Karn's algorithm: retransmissions make RTT ambiguous, clear pending measurement.
            state.pending_data_rtt = None;
            let overlap = next_seq.wrapping_sub(tcp.seq) as usize;
            state.retransmissions = state.retransmissions.saturating_add(1);
            self.total_retransmissions = self.total_retransmissions.saturating_add(1);
            events.retransmission = true;

            if overlap < payload.len() {
                if let Some(tail) = payload.get(overlap..) {
                    Self::append_bounded(state, tail, self.config.max_stream_bytes);
                    contiguous_bytes.extend_from_slice(tail);
                    let tail_len = u32::try_from(tail.len()).unwrap_or(u32::MAX);
                    state.next_seq = Some(next_seq.wrapping_add(tail_len));
                    Self::drain_ooo(state, self.config.max_stream_bytes, &mut contiguous_bytes);
                }
            }
        } else {
            // Out-of-order segment ahead of next_seq
            state.out_of_order_count = state.out_of_order_count.saturating_add(1);
            self.total_out_of_order = self.total_out_of_order.saturating_add(1);
            events.out_of_order = true;

            let budget_left = self
                .config
                .max_stream_bytes
                .saturating_sub(state.total_buffered_bytes.saturating_add(state.ooo_bytes));
            if budget_left > 0
                && state.ooo_segments.len() < MAX_OOO_SEGMENTS_PER_FLOW
                && !state.ooo_segments.contains_key(&tcp.seq)
            {
                let take = payload.len().min(budget_left);
                if let Some(slice) = payload.get(..take) {
                    state.ooo_bytes = state.ooo_bytes.saturating_add(slice.len());
                    state.ooo_segments.insert(tcp.seq, slice.to_vec());
                }
            }
        }

        TcpIngestOutcome {
            health: events,
            contiguous_bytes,
        }
    }

    fn append_bounded(state: &mut StreamState, data: &[u8], max_stream_bytes: usize) {
        let remaining_cap = max_stream_bytes.saturating_sub(state.total_buffered_bytes);
        let to_copy = data.len().min(remaining_cap);
        if to_copy > 0 {
            if let Some(slice) = data.get(..to_copy) {
                state.buffer.extend_from_slice(slice);
                state.total_buffered_bytes = state.total_buffered_bytes.saturating_add(to_copy);
            }
        }
    }

    fn drain_ooo(state: &mut StreamState, max_stream_bytes: usize, contiguous_bytes: &mut Vec<u8>) {
        while let Some(next_seq) = state.next_seq {
            let Some((&seg_seq, _)) = state.ooo_segments.first_key_value() else {
                break;
            };
            let diff = seg_seq.wrapping_sub(next_seq) as i32;
            if diff > 0 {
                break;
            }
            let Some(seg_data) = state.ooo_segments.remove(&seg_seq) else {
                break;
            };
            state.ooo_bytes = state.ooo_bytes.saturating_sub(seg_data.len());
            if diff == 0 {
                Self::append_bounded(state, &seg_data, max_stream_bytes);
                contiguous_bytes.extend_from_slice(&seg_data);
                let len_u32 = u32::try_from(seg_data.len()).unwrap_or(u32::MAX);
                state.next_seq = Some(next_seq.wrapping_add(len_u32));
            } else {
                let overlap = next_seq.wrapping_sub(seg_seq) as usize;
                if overlap < seg_data.len() {
                    if let Some(tail) = seg_data.get(overlap..) {
                        Self::append_bounded(state, tail, max_stream_bytes);
                        contiguous_bytes.extend_from_slice(tail);
                        let tail_len = u32::try_from(tail.len()).unwrap_or(u32::MAX);
                        state.next_seq = Some(next_seq.wrapping_add(tail_len));
                    }
                }
            }
        }
    }

    pub fn stream_buffer(&self, key: &FlowKey) -> Option<&[u8]> {
        self.flows.get(key).map(|s| s.buffer.as_slice())
    }

    pub fn consume(&mut self, key: &FlowKey, bytes: usize) {
        if let Some(state) = self.flows.get_mut(key) {
            let n = bytes.min(state.buffer.len());
            state.buffer.drain(..n);
        }
    }

    pub fn flow_retransmissions(&self, key: &FlowKey) -> u64 {
        self.flows.get(key).map_or(0, |s| s.retransmissions)
    }

    pub fn flow_rtt_ns(&self, key: &FlowKey) -> Option<i64> {
        self.flows.get(key).and_then(|s| s.handshake_rtt_ns)
    }

    pub fn flow_srtt_ns(&self, key: &FlowKey) -> Option<i64> {
        self.flows.get(key).and_then(|s| s.srtt_ns)
    }

    pub fn flow_rtt_jitter_ns(&self, key: &FlowKey) -> Option<i64> {
        self.flows.get(key).and_then(|s| s.rttvar_ns)
    }

    pub fn stats(&self) -> ReassemblyStats {
        ReassemblyStats {
            active_flows: self.flows.len(),
            evicted_flows: self.evicted_flows,
            total_retransmissions: self.total_retransmissions,
            total_duplicate_acks: self.total_duplicate_acks,
            total_out_of_order: self.total_out_of_order,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::TcpFlags;
    use std::net::Ipv4Addr;

    fn tcp_hdr(seq: u32, ack_num: u32, syn: bool, ack: bool) -> TcpMeta {
        TcpMeta {
            src_port: 0,
            dst_port: 0,
            seq,
            ack_num,
            data_offset: 5,
            window: 65535,
            flags: TcpFlags {
                syn,
                ack,
                ..TcpFlags::default()
            },
        }
    }

    #[test]
    fn outbound_only_rtt_ignores_inbound_kernel_ack_on_syn_and_midstream_flows() {
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123));
        let server_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let c2s = FlowKey {
            src_ip: client_ip,
            src_port: 41000,
            dst_ip: server_ip,
            dst_port: 443,
        };
        let s2c = c2s.reverse();

        // 1. Flow with SYN handshake
        let mut r = TcpReassembler::new(ReassemblerConfig::default());
        r.ingest(c2s, &tcp_hdr(1000, 0, true, false), &[], 100_000_000);
        let h_synack = r.ingest(s2c, &tcp_hdr(5000, 1001, true, true), &[], 125_000_000);
        assert_eq!(h_synack.handshake_rtt_ns, Some(25_000_000));
        assert_eq!(r.flow_srtt_ns(&c2s), Some(25_000_000));
        r.ingest(c2s, &tcp_hdr(1001, 5001, false, true), &[], 125_050_000);

        // Inbound server data followed 50us later by local client kernel ACK MUST NOT skew RTT!
        r.ingest(
            s2c,
            &tcp_hdr(5001, 1001, false, true),
            b"server-payload-chunk",
            200_000_000,
        );
        let h_kernel_ack = r.ingest(c2s, &tcp_hdr(1001, 5021, false, true), &[], 200_050_000);
        assert_eq!(
            h_kernel_ack.srtt_ns, None,
            "local kernel ACK of inbound server data must NOT emit an RTT sample"
        );
        assert_eq!(
            r.flow_srtt_ns(&c2s),
            Some(25_000_000),
            "flow SRTT must remain untouched at 25ms"
        );

        // Outbound client data -> 33ms later server ACK DOES update SRTT
        r.ingest(
            c2s,
            &tcp_hdr(1001, 5021, false, true),
            b"GET / HTTP/1.1\r\n\r\n",
            300_000_000,
        );
        let h_srv_ack = r.ingest(s2c, &tcp_hdr(5021, 1019, false, true), &[], 333_000_000);
        let expected_srtt = (7 * 25_000_000 + 33_000_000) / 8;
        assert_eq!(h_srv_ack.srtt_ns, Some(expected_srtt));

        // 2. Mid-stream capture (no SYN seen) using local_ips orientation
        let mut mid = TcpReassembler::new(ReassemblerConfig::default());
        mid.set_local_ips([client_ip]);
        // Server burst arrives first -> kernel ACK 50us later -> no RTT sampled
        mid.ingest(
            s2c,
            &tcp_hdr(9000, 2000, false, true),
            b"midstream-srv-data",
            10_000_000,
        );
        let mid_ack = mid.ingest(c2s, &tcp_hdr(2000, 9018, false, true), &[], 10_050_000);
        assert_eq!(mid_ack.srtt_ns, None);
        assert_eq!(mid_ack.handshake_rtt_ns, None);

        // Outbound client request -> 20ms later server ACK DOES sample 20ms RTT
        mid.ingest(c2s, &tcp_hdr(2000, 9018, false, true), b"ping", 100_000_000);
        let mid_rtt = mid.ingest(s2c, &tcp_hdr(9018, 2004, false, true), &[], 120_000_000);
        assert_eq!(mid_rtt.srtt_ns, Some(20_000_000));
    }

    #[test]
    fn keep_alive_0b_and_1b_probes_and_peer_reply_ack_vs_true_dupack() {
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 29, 123));
        let server_ip = IpAddr::V4(Ipv4Addr::new(140, 82, 114, 25));
        let c2s = FlowKey {
            src_ip: client_ip,
            src_port: 51111,
            dst_ip: server_ip,
            dst_port: 443,
        };
        let s2c = c2s.reverse();

        let mut r = TcpReassembler::new(ReassemblerConfig::default());
        // Initialize sequence numbers in both directions (c2s next=110, s2c next=505)
        r.ingest(
            c2s,
            &tcp_hdr(100, 500, false, true),
            b"0123456789",
            1_000_000,
        );
        r.ingest(s2c, &tcp_hdr(500, 110, false, true), b"hello", 2_000_000);

        // 0-byte keep-alive probe: seq = 110 - 1 = 109
        let ka_0b = r.ingest(c2s, &tcp_hdr(109, 505, false, true), &[], 10_000_000);
        assert!(ka_0b.keep_alive);
        assert!(!ka_0b.duplicate_ack);
        assert!(!ka_0b.retransmission);

        // Peer reply pure ACK while one-shot pending_keep_alive_reply is armed -> Keep-Alive, NOT DupACK!
        let ka_reply = r.ingest(s2c, &tcp_hdr(505, 110, false, true), &[], 10_020_000);
        assert!(ka_reply.keep_alive);
        assert!(!ka_reply.duplicate_ack);

        // 1-byte keep-alive probe (Windows/macOS style): seq = 109, len = 1
        let ka_1b = r.ingest(c2s, &tcp_hdr(109, 505, false, true), b"\x00", 20_000_000);
        assert!(ka_1b.keep_alive);
        assert!(!ka_1b.retransmission);
        assert!(!ka_1b.duplicate_ack);

        // Peer reply consumes the armed flag
        let ka_reply2 = r.ingest(s2c, &tcp_hdr(505, 110, false, true), &[], 20_020_000);
        assert!(ka_reply2.keep_alive);
        assert!(!ka_reply2.duplicate_ack);

        // Genuine DupACK immediately after (flag now consumed) -> MUST report duplicate_ack!
        let true_dupack = r.ingest(s2c, &tcp_hdr(505, 110, false, true), &[], 30_000_000);
        assert!(!true_dupack.keep_alive);
        assert!(true_dupack.duplicate_ack);

        // Armed pending_keep_alive_reply MUST clear on unrelated packet (e.g., peer sends payload),
        // so a later dup-ACK is NOT swallowed
        let ka_0b_again = r.ingest(c2s, &tcp_hdr(109, 505, false, true), &[], 40_000_000);
        assert!(ka_0b_again.keep_alive);
        let peer_data = r.ingest(s2c, &tcp_hdr(505, 110, false, true), b"DATA", 41_000_000);
        assert!(!peer_data.keep_alive);
        let later_dupack = r.ingest(s2c, &tcp_hdr(509, 110, false, true), &[], 42_000_000);
        assert!(!later_dupack.keep_alive);
        assert!(later_dupack.duplicate_ack);
    }
}
