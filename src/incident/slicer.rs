use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::{Block, PcapNgWriter};
use pcap_file::DataLink;

use crate::capture::ring_buffer::RingBuffer;
use crate::capture::{LinkType, RawPacket};
use crate::config::SlicerConfig;
use crate::decode::{dissect_packet, DecodedPacket, NetworkInfo, TransportInfo};

#[derive(Debug, Clone)]
pub struct CompletedSlice {
    pub alert_id: u64,
    pub rule_id: String,
    pub path: PathBuf,
    pub packet_count: usize,
}

#[derive(Debug)]
struct PendingSlice {
    alert_id: u64,
    rule_id: String,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    end_ts_ns: i64,
    packets: Vec<RawPacket>,
    seen_indices: HashSet<u64>,
}

pub struct EvidenceSlicer {
    evidence_dir: PathBuf,
    pre_trigger_ns: i64,
    post_trigger_ns: i64,
    max_pending: usize,
    pending: Vec<PendingSlice>,
}

impl EvidenceSlicer {
    pub fn new(evidence_dir: PathBuf, config: &SlicerConfig) -> Self {
        Self {
            evidence_dir,
            pre_trigger_ns: i64::try_from(config.pre_trigger_secs)
                .unwrap_or(30)
                .saturating_mul(1_000_000_000),
            post_trigger_ns: i64::try_from(config.post_trigger_secs)
                .unwrap_or(10)
                .saturating_mul(1_000_000_000),
            max_pending: config.max_pending_slices.max(1),
            pending: Vec::new(),
        }
    }

    fn matches_context(decoded: &DecodedPacket, src_ip: IpAddr, dst_ip: IpAddr) -> bool {
        match &decoded.network {
            Some(NetworkInfo::Ip {
                src_ip: ps,
                dst_ip: pd,
                ..
            }) => {
                if (*ps == src_ip && *pd == dst_ip) || (*ps == dst_ip && *pd == src_ip) {
                    return true;
                }
                // Include DNS context involving src_ip
                let is_dns = match &decoded.transport {
                    Some(TransportInfo::Udp(u)) => u.src_port == 53 || u.dst_port == 53,
                    Some(TransportInfo::Tcp(t)) => t.src_port == 53 || t.dst_port == 53,
                    _ => false,
                };
                is_dns && (*ps == src_ip || *pd == src_ip)
            }
            Some(NetworkInfo::Arp(arp)) => {
                let s = IpAddr::V4(arp.sender_ip);
                let t = IpAddr::V4(arp.target_ip);
                s == src_ip || t == src_ip || s == dst_ip || t == dst_ip
            }
            None => false,
        }
    }

    pub fn trigger(
        &mut self,
        alert_id: u64,
        rule_id: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        trigger_ts_ns: i64,
        ring: &RingBuffer,
    ) -> Vec<CompletedSlice> {
        let mut completed = Vec::new();
        while self.pending.len() >= self.max_pending {
            if !self.pending.is_empty() {
                let removed = self.pending.remove(0);
                if let Some(done) = Self::write_slice(&self.evidence_dir, removed) {
                    completed.push(done);
                }
            }
        }

        let from_ts = trigger_ts_ns.saturating_sub(self.pre_trigger_ns);
        let initial_packets = ring.snapshot_window(from_ts, trigger_ts_ns, |raw| {
            dissect_packet(raw).is_ok_and(|dec| Self::matches_context(&dec, src_ip, dst_ip))
        });
        let seen_indices: HashSet<u64> = initial_packets.iter().map(|p| p.index).collect();

        self.pending.push(PendingSlice {
            alert_id,
            rule_id: rule_id.to_string(),
            src_ip,
            dst_ip,
            end_ts_ns: trigger_ts_ns.saturating_add(self.post_trigger_ns),
            packets: initial_packets,
            seen_indices,
        });

        completed
    }

    pub fn feed_packet(&mut self, raw: &RawPacket, decoded: &DecodedPacket) -> Vec<CompletedSlice> {
        let mut completed = Vec::new();
        let mut i = 0;
        while i < self.pending.len() {
            if raw.timestamp_ns > self.pending[i].end_ts_ns {
                let slice = self.pending.remove(i);
                if let Some(done) = Self::write_slice(&self.evidence_dir, slice) {
                    completed.push(done);
                }
            } else {
                let slice = &mut self.pending[i];
                if !slice.seen_indices.contains(&raw.index)
                    && Self::matches_context(decoded, slice.src_ip, slice.dst_ip)
                {
                    slice.seen_indices.insert(raw.index);
                    slice.packets.push(raw.clone());
                }
                i += 1;
            }
        }
        completed
    }

    pub fn flush_all(&mut self) -> Vec<CompletedSlice> {
        let mut completed = Vec::new();
        let drained = std::mem::take(&mut self.pending);
        for slice in drained {
            if let Some(done) = Self::write_slice(&self.evidence_dir, slice) {
                completed.push(done);
            }
        }
        completed
    }

    /// Immediately exports an arbitrary slice of packets (sorted by `(timestamp_ns, index)`)
    /// without waiting for a post-trigger window. Uses `.pcap` for uniform link types and
    /// `.pcapng` with per-link-type IDBs when heterogeneous link types are present.
    pub fn export_packets_slice(
        evidence_dir: &Path,
        export_id: u64,
        label: &str,
        packets: &[RawPacket],
    ) -> Option<CompletedSlice> {
        Self::write_packets_slice(evidence_dir, "export", export_id, label, packets)
    }

    fn sanitize_rule_id(rule_id: &str) -> String {
        rule_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    }

    fn link_type_to_datalink(lt: LinkType) -> DataLink {
        match lt {
            LinkType::Ethernet => DataLink::ETHERNET,
            LinkType::RawIp => DataLink::RAW,
            LinkType::LinuxSll => DataLink::LINUX_SLL,
            LinkType::LinuxSll2 => DataLink::LINUX_SLL2,
            LinkType::Other(v) => DataLink::from(v),
        }
    }

    fn write_slice(evidence_dir: &Path, slice: PendingSlice) -> Option<CompletedSlice> {
        Self::write_packets_slice(
            evidence_dir,
            "alert",
            slice.alert_id,
            &slice.rule_id,
            &slice.packets,
        )
    }

    fn write_packets_slice(
        evidence_dir: &Path,
        prefix: &str,
        slice_id: u64,
        rule_or_label: &str,
        packets: &[RawPacket],
    ) -> Option<CompletedSlice> {
        if fs::create_dir_all(evidence_dir).is_err() {
            return None;
        }
        let safe_label = Self::sanitize_rule_id(rule_or_label);

        let mut sorted: Vec<&RawPacket> = packets.iter().collect();
        sorted.sort_by_key(|p| (p.timestamp_ns, p.index));

        let distinct_link_types: HashSet<LinkType> = sorted.iter().map(|p| p.link_type).collect();
        let heterogeneous = distinct_link_types.len() > 1;

        if heterogeneous {
            let filename = format!("{prefix}_{slice_id:04}_{safe_label}.pcapng");
            let path = evidence_dir.join(filename);
            let file = File::create(&path).ok()?;
            let mut writer = PcapNgWriter::new(file).ok()?;

            let mut iface_map: HashMap<(LinkType, Option<String>), u32> = HashMap::new();
            let mut next_iface_id: u32 = 0;

            for pkt in &sorted {
                let key = (pkt.link_type, pkt.interface.clone());
                if let Entry::Vacant(vacant) = iface_map.entry(key) {
                    let mut opts = vec![InterfaceDescriptionOption::IfTsResol(9)];
                    if let Some(name) = &pkt.interface {
                        opts.push(InterfaceDescriptionOption::IfName(Cow::Borrowed(name)));
                    }
                    let idb = InterfaceDescriptionBlock {
                        linktype: Self::link_type_to_datalink(pkt.link_type),
                        snaplen: 65535,
                        options: opts,
                    };
                    writer.write_block(&Block::InterfaceDescription(idb)).ok()?;
                    vacant.insert(next_iface_id);
                    next_iface_id = next_iface_id.saturating_add(1);
                }
            }

            let mut written = 0usize;
            for pkt in &sorted {
                let key = (pkt.link_type, pkt.interface.clone());
                let iface_id = *iface_map.get(&key)?;
                let ts_nonneg = pkt.timestamp_ns.max(0) as u64;
                let orig_len = pkt
                    .orig_len
                    .max(u32::try_from(pkt.data.len()).unwrap_or(u32::MAX));
                let epb = EnhancedPacketBlock {
                    interface_id: iface_id,
                    timestamp: Duration::from_nanos(ts_nonneg),
                    original_len: orig_len,
                    data: Cow::Borrowed(pkt.data.as_slice()),
                    options: Vec::new(),
                };
                if writer.write_block(&Block::EnhancedPacket(epb)).is_ok() {
                    written = written.saturating_add(1);
                }
            }

            return Some(CompletedSlice {
                alert_id: slice_id,
                rule_id: rule_or_label.to_string(),
                path,
                packet_count: written,
            });
        }

        let filename = format!("{prefix}_{slice_id:04}_{safe_label}.pcap");
        let path = evidence_dir.join(filename);

        let primary_lt = sorted
            .first()
            .map(|p| p.link_type)
            .unwrap_or(LinkType::Ethernet);
        let header = PcapHeader {
            datalink: Self::link_type_to_datalink(primary_lt),
            ..PcapHeader::default()
        };

        let file = File::create(&path).ok()?;
        let mut writer = PcapWriter::with_header(file, header).ok()?;
        let mut written = 0usize;

        for pkt in &sorted {
            let ts_nonneg = pkt.timestamp_ns.max(0) as u64;
            let secs = ts_nonneg / 1_000_000_000;
            let nanos = (ts_nonneg % 1_000_000_000) as u32;
            let orig_len = pkt
                .orig_len
                .max(u32::try_from(pkt.data.len()).unwrap_or(u32::MAX));
            let pcap_pkt = PcapPacket::new(Duration::new(secs, nanos), orig_len, &pkt.data);
            if writer.write_packet(&pcap_pkt).is_ok() {
                written = written.saturating_add(1);
            }
        }

        Some(CompletedSlice {
            alert_id: slice_id,
            rule_id: rule_or_label.to_string(),
            path,
            packet_count: written,
        })
    }
}
