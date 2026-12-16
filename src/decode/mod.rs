pub mod analyzer;
pub mod dns;
pub mod enrich;
pub mod http;
pub mod ja4;
pub mod pqc;
pub mod quic;
pub mod tcp_reassembly;
pub mod tls;

use std::net::{IpAddr, Ipv4Addr};

use etherparse::{EtherType, NetSlice, SlicedPacket, TransportSlice};
use serde::{Deserialize, Serialize};

use crate::capture::{LinkType, RawPacket};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
const ETHERTYPE_VLAN_8021AD: u16 = 0x88A8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ByteSpan {
    pub offset: usize,
    pub len: usize,
}

impl ByteSpan {
    pub const fn new(offset: usize, len: usize) -> Self {
        Self { offset, len }
    }

    pub fn end(self) -> usize {
        self.offset.saturating_add(self.len)
    }

    pub fn clamped(offset: usize, len: usize, max_len: usize) -> Option<Self> {
        if offset >= max_len || len == 0 {
            return None;
        }
        let clamped_len = len.min(max_len.saturating_sub(offset));
        (clamped_len > 0).then_some(Self {
            offset,
            len: clamped_len,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LayerOffsets {
    pub l2_len: usize,
    pub l3_offset: usize,
    pub l3_len: usize,
    pub l4_offset: usize,
    pub l4_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("packet truncated for {layer}: needed {needed} bytes, got {actual}")]
    Truncated {
        layer: &'static str,
        needed: usize,
        actual: usize,
    },
    #[error("unsupported link type: {0}")]
    UnsupportedLinkType(LinkType),
    #[error("malformed L3/L4 header: {0}")]
    MalformedHeader(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum L4Proto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl L4Proto {
    pub fn from_ip_number(num: u8) -> Self {
        match num {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 | 58 => Self::Icmp,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpInfo {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkInfo {
    Ip {
        src_ip: IpAddr,
        dst_ip: IpAddr,
        version: u8,
        ttl: u8,
        proto: L4Proto,
    },
    Arp(ArpInfo),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub fin: bool,
    pub syn: bool,
    pub rst: bool,
    pub psh: bool,
    pub ack: bool,
    pub urg: bool,
    pub ece: bool,
    pub cwr: bool,
}

impl TcpFlags {
    pub fn is_syn_only(self) -> bool {
        self.syn && !self.ack && !self.rst && !self.fin
    }

    pub fn is_syn_ack(self) -> bool {
        self.syn && self.ack && !self.rst
    }

    pub fn is_xmas(self) -> bool {
        self.fin && self.psh && self.urg && !self.syn && !self.rst
    }

    pub fn is_null(self) -> bool {
        !self.fin && !self.syn && !self.rst && !self.psh && !self.ack && !self.urg
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpMeta {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack_num: u32,
    pub data_offset: u8,
    pub window: u16,
    pub flags: TcpFlags,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMeta {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportInfo {
    Tcp(TcpMeta),
    Udp(UdpMeta),
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPacket {
    pub index: u64,
    pub timestamp_ns: i64,
    pub link_type: LinkType,
    pub raw_len: u32,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub vlan_ids: Vec<u16>,
    pub network: Option<NetworkInfo>,
    pub transport: Option<TransportInfo>,
    pub payload: Vec<u8>,
    pub layer_offsets: LayerOffsets,
    pub interface: Option<String>,
}

impl DecodedPacket {
    pub fn summary(&self) -> String {
        match (&self.network, &self.transport) {
            (Some(NetworkInfo::Arp(arp)), _) => format!(
                "ARP op={} {} -> {}",
                arp.operation, arp.sender_ip, arp.target_ip
            ),
            (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Tcp(tcp))) => {
                format!(
                    "{}:{} -> {}:{} TCP len={}",
                    src_ip,
                    tcp.src_port,
                    dst_ip,
                    tcp.dst_port,
                    self.payload.len()
                )
            }
            (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(TransportInfo::Udp(udp))) => {
                format!(
                    "{}:{} -> {}:{} UDP len={}",
                    src_ip,
                    udp.src_port,
                    dst_ip,
                    udp.dst_port,
                    self.payload.len()
                )
            }
            (
                Some(NetworkInfo::Ip {
                    src_ip,
                    dst_ip,
                    proto,
                    ..
                }),
                _,
            ) => format!("{} -> {} {:?}", src_ip, dst_ip, proto),
            _ => format!("{} len={}", self.link_type, self.raw_len),
        }
    }
}

fn subslice_offset(base: &[u8], sub: &[u8]) -> Option<usize> {
    let base_start = base.as_ptr() as usize;
    let base_end = base_start.checked_add(base.len())?;
    let sub_start = sub.as_ptr() as usize;
    let sub_end = sub_start.checked_add(sub.len())?;
    if sub_start >= base_start && sub_end <= base_end {
        Some(sub_start - base_start)
    } else {
        None
    }
}

fn read_u16_be(slice: &[u8], offset: usize, layer: &'static str) -> Result<u16, DecodeError> {
    let end = offset.checked_add(2).ok_or(DecodeError::Truncated {
        layer,
        needed: usize::MAX,
        actual: slice.len(),
    })?;
    let bytes = slice.get(offset..end).ok_or(DecodeError::Truncated {
        layer,
        needed: end,
        actual: slice.len(),
    })?;
    let arr: [u8; 2] = bytes.try_into().map_err(|_| DecodeError::Truncated {
        layer,
        needed: end,
        actual: slice.len(),
    })?;
    Ok(u16::from_be_bytes(arr))
}

fn read_mac(slice: &[u8], offset: usize, layer: &'static str) -> Result<[u8; 6], DecodeError> {
    let end = offset.checked_add(6).ok_or(DecodeError::Truncated {
        layer,
        needed: usize::MAX,
        actual: slice.len(),
    })?;
    let bytes = slice.get(offset..end).ok_or(DecodeError::Truncated {
        layer,
        needed: end,
        actual: slice.len(),
    })?;
    bytes.try_into().map_err(|_| DecodeError::Truncated {
        layer,
        needed: end,
        actual: slice.len(),
    })
}

fn read_ipv4(slice: &[u8], offset: usize, layer: &'static str) -> Result<Ipv4Addr, DecodeError> {
    let end = offset.checked_add(4).ok_or(DecodeError::Truncated {
        layer,
        needed: usize::MAX,
        actual: slice.len(),
    })?;
    let bytes = slice.get(offset..end).ok_or(DecodeError::Truncated {
        layer,
        needed: end,
        actual: slice.len(),
    })?;
    let arr: [u8; 4] = bytes.try_into().map_err(|_| DecodeError::Truncated {
        layer,
        needed: end,
        actual: slice.len(),
    })?;
    Ok(Ipv4Addr::from(arr))
}

fn strip_vlans<'a>(
    mut ether_type: u16,
    mut payload: &'a [u8],
    vlan_ids: &mut Vec<u16>,
) -> Result<(u16, &'a [u8]), DecodeError> {
    // Cap VLAN tag depth at 4 to prevent degenerate loops
    for _ in 0..4 {
        if ether_type == ETHERTYPE_VLAN_8021Q || ether_type == ETHERTYPE_VLAN_8021AD {
            let tci = read_u16_be(payload, 0, "VLAN")?;
            let next_type = read_u16_be(payload, 2, "VLAN")?;
            vlan_ids.push(tci & 0x0FFF);
            payload = payload.get(4..).ok_or(DecodeError::Truncated {
                layer: "VLAN",
                needed: 4,
                actual: payload.len(),
            })?;
            ether_type = next_type;
        } else {
            break;
        }
    }
    Ok((ether_type, payload))
}

fn parse_arp(data: &[u8]) -> Result<ArpInfo, DecodeError> {
    if data.len() < 28 {
        return Err(DecodeError::Truncated {
            layer: "ARP",
            needed: 28,
            actual: data.len(),
        });
    }
    let htype = read_u16_be(data, 0, "ARP")?;
    let ptype = read_u16_be(data, 2, "ARP")?;
    let hlen = *data.get(4).ok_or(DecodeError::Truncated {
        layer: "ARP",
        needed: 5,
        actual: data.len(),
    })?;
    let plen = *data.get(5).ok_or(DecodeError::Truncated {
        layer: "ARP",
        needed: 6,
        actual: data.len(),
    })?;
    if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
        return Err(DecodeError::MalformedHeader(format!(
            "unsupported ARP hw/proto lengths: htype={htype} ptype={ptype:#06x} hlen={hlen} plen={plen}"
        )));
    }
    let operation = read_u16_be(data, 6, "ARP")?;
    let sender_mac = read_mac(data, 8, "ARP")?;
    let sender_ip = read_ipv4(data, 14, "ARP")?;
    let target_mac = read_mac(data, 18, "ARP")?;
    let target_ip = read_ipv4(data, 24, "ARP")?;

    Ok(ArpInfo {
        operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

fn populate_from_sliced(
    raw_frame: &[u8],
    sliced: SlicedPacket<'_>,
    decoded: &mut DecodedPacket,
) -> Result<(), DecodeError> {
    if let Some(net) = sliced.net {
        match net {
            NetSlice::Ipv4(ipv4) => {
                let hdr = ipv4.header();
                if let Some(off) = subslice_offset(raw_frame, hdr.slice()) {
                    decoded.layer_offsets.l3_offset = off;
                    decoded.layer_offsets.l3_len = hdr.slice().len();
                }
                let src_ip = IpAddr::V4(Ipv4Addr::from(hdr.source()));
                let dst_ip = IpAddr::V4(Ipv4Addr::from(hdr.destination()));
                let proto = L4Proto::from_ip_number(hdr.protocol().0);
                decoded.network = Some(NetworkInfo::Ip {
                    src_ip,
                    dst_ip,
                    version: 4,
                    ttl: hdr.ttl(),
                    proto,
                });
            }
            NetSlice::Ipv6(ipv6) => {
                let hdr = ipv6.header();
                if let Some(off) = subslice_offset(raw_frame, hdr.slice()) {
                    decoded.layer_offsets.l3_offset = off;
                    // Include IPv6 fixed header + any extension headers up to L4
                    let ext_total = ipv6.extensions().slice().len();
                    decoded.layer_offsets.l3_len = hdr.slice().len().saturating_add(ext_total);
                }
                let src_ip = IpAddr::V6(hdr.source_addr());
                let dst_ip = IpAddr::V6(hdr.destination_addr());
                let proto = L4Proto::from_ip_number(hdr.next_header().0);
                decoded.network = Some(NetworkInfo::Ip {
                    src_ip,
                    dst_ip,
                    version: 6,
                    ttl: hdr.hop_limit(),
                    proto,
                });
            }
        }
    }

    if let Some(transport) = sliced.transport {
        match transport {
            TransportSlice::Tcp(tcp) => {
                let tcp_slice = tcp.slice();
                let payload_slice = tcp.payload();
                if let Some(l4_off) = subslice_offset(raw_frame, tcp_slice) {
                    decoded.layer_offsets.l4_offset = l4_off;
                    let hdr_len = usize::from(tcp.data_offset())
                        .saturating_mul(4)
                        .max(20)
                        .min(tcp_slice.len());
                    decoded.layer_offsets.l4_len = hdr_len;
                }
                if let Some(p_off) = subslice_offset(raw_frame, payload_slice) {
                    decoded.layer_offsets.payload_offset = p_off;
                    decoded.layer_offsets.payload_len = payload_slice.len();
                } else {
                    decoded.layer_offsets.payload_offset = decoded
                        .layer_offsets
                        .l4_offset
                        .saturating_add(decoded.layer_offsets.l4_len);
                    decoded.layer_offsets.payload_len = payload_slice.len();
                }
                let flags = TcpFlags {
                    fin: tcp.fin(),
                    syn: tcp.syn(),
                    rst: tcp.rst(),
                    psh: tcp.psh(),
                    ack: tcp.ack(),
                    urg: tcp.urg(),
                    ece: tcp.ece(),
                    cwr: tcp.cwr(),
                };
                decoded.transport = Some(TransportInfo::Tcp(TcpMeta {
                    src_port: tcp.source_port(),
                    dst_port: tcp.destination_port(),
                    seq: tcp.sequence_number(),
                    ack_num: tcp.acknowledgment_number(),
                    data_offset: tcp.data_offset(),
                    window: tcp.window_size(),
                    flags,
                }));
                decoded.payload = payload_slice.to_vec();
            }
            TransportSlice::Udp(udp) => {
                let udp_slice = udp.slice();
                let payload_slice = udp.payload();
                if let Some(l4_off) = subslice_offset(raw_frame, udp_slice) {
                    decoded.layer_offsets.l4_offset = l4_off;
                    decoded.layer_offsets.l4_len = 8usize.min(udp_slice.len());
                }
                if let Some(p_off) = subslice_offset(raw_frame, payload_slice) {
                    decoded.layer_offsets.payload_offset = p_off;
                    decoded.layer_offsets.payload_len = payload_slice.len();
                } else {
                    decoded.layer_offsets.payload_offset = decoded
                        .layer_offsets
                        .l4_offset
                        .saturating_add(decoded.layer_offsets.l4_len);
                    decoded.layer_offsets.payload_len = payload_slice.len();
                }
                decoded.transport = Some(TransportInfo::Udp(UdpMeta {
                    src_port: udp.source_port(),
                    dst_port: udp.destination_port(),
                    length: udp.length(),
                }));
                decoded.payload = payload_slice.to_vec();
            }
            TransportSlice::Icmpv4(icmp) => {
                let icmp_slice = icmp.slice();
                let payload_slice = icmp.payload();
                if let Some(l4_off) = subslice_offset(raw_frame, icmp_slice) {
                    decoded.layer_offsets.l4_offset = l4_off;
                    decoded.layer_offsets.l4_len =
                        icmp_slice.len().saturating_sub(payload_slice.len());
                }
                if let Some(p_off) = subslice_offset(raw_frame, payload_slice) {
                    decoded.layer_offsets.payload_offset = p_off;
                    decoded.layer_offsets.payload_len = payload_slice.len();
                }
                decoded.transport = Some(TransportInfo::Icmp);
                decoded.payload = payload_slice.to_vec();
            }
            TransportSlice::Icmpv6(icmp) => {
                let icmp_slice = icmp.slice();
                let payload_slice = icmp.payload();
                if let Some(l4_off) = subslice_offset(raw_frame, icmp_slice) {
                    decoded.layer_offsets.l4_offset = l4_off;
                    decoded.layer_offsets.l4_len =
                        icmp_slice.len().saturating_sub(payload_slice.len());
                }
                if let Some(p_off) = subslice_offset(raw_frame, payload_slice) {
                    decoded.layer_offsets.payload_offset = p_off;
                    decoded.layer_offsets.payload_len = payload_slice.len();
                }
                decoded.transport = Some(TransportInfo::Icmp);
                decoded.payload = payload_slice.to_vec();
            }
        }
    } else {
        let l3_end = decoded
            .layer_offsets
            .l3_offset
            .saturating_add(decoded.layer_offsets.l3_len);
        decoded.layer_offsets.l4_offset = l3_end;
        decoded.layer_offsets.payload_offset = l3_end;
    }

    Ok(())
}

pub fn dissect_packet(raw: &RawPacket) -> Result<DecodedPacket, DecodeError> {
    let mut decoded = DecodedPacket {
        index: raw.index,
        timestamp_ns: raw.timestamp_ns,
        link_type: raw.link_type,
        raw_len: raw.orig_len,
        src_mac: None,
        dst_mac: None,
        vlan_ids: Vec::new(),
        network: None,
        transport: None,
        payload: Vec::new(),
        layer_offsets: LayerOffsets::default(),
        interface: raw.interface.clone(),
    };

    let data = raw.data.as_slice();

    match raw.link_type {
        LinkType::Ethernet => {
            if data.len() < 14 {
                return Err(DecodeError::Truncated {
                    layer: "Ethernet",
                    needed: 14,
                    actual: data.len(),
                });
            }
            decoded.dst_mac = Some(read_mac(data, 0, "Ethernet")?);
            decoded.src_mac = Some(read_mac(data, 6, "Ethernet")?);
            let initial_ether_type = read_u16_be(data, 12, "Ethernet")?;
            let after_eth = data.get(14..).ok_or(DecodeError::Truncated {
                layer: "Ethernet",
                needed: 14,
                actual: data.len(),
            })?;
            let (ether_type, l3_payload) =
                strip_vlans(initial_ether_type, after_eth, &mut decoded.vlan_ids)?;
            let l2_len = data.len().saturating_sub(l3_payload.len());
            decoded.layer_offsets.l2_len = l2_len;
            decoded.layer_offsets.l3_offset = l2_len;
            dissect_ether_payload(data, ether_type, l3_payload, &mut decoded)?;
        }
        LinkType::LinuxSll => {
            if data.len() < 16 {
                return Err(DecodeError::Truncated {
                    layer: "LinuxSLL",
                    needed: 16,
                    actual: data.len(),
                });
            }
            let addr_len = read_u16_be(data, 4, "LinuxSLL")?;
            if addr_len == 6 {
                decoded.src_mac = Some(read_mac(data, 6, "LinuxSLL")?);
            }
            let initial_ether_type = read_u16_be(data, 14, "LinuxSLL")?;
            let after_sll = data.get(16..).ok_or(DecodeError::Truncated {
                layer: "LinuxSLL",
                needed: 16,
                actual: data.len(),
            })?;
            let (ether_type, l3_payload) =
                strip_vlans(initial_ether_type, after_sll, &mut decoded.vlan_ids)?;
            let l2_len = data.len().saturating_sub(l3_payload.len());
            decoded.layer_offsets.l2_len = l2_len;
            decoded.layer_offsets.l3_offset = l2_len;
            dissect_ether_payload(data, ether_type, l3_payload, &mut decoded)?;
        }
        LinkType::LinuxSll2 => {
            if data.len() < 20 {
                return Err(DecodeError::Truncated {
                    layer: "LinuxSLL2",
                    needed: 20,
                    actual: data.len(),
                });
            }
            let initial_ether_type = read_u16_be(data, 0, "LinuxSLL2")?;
            let addr_len = *data.get(11).ok_or(DecodeError::Truncated {
                layer: "LinuxSLL2",
                needed: 12,
                actual: data.len(),
            })?;
            if addr_len == 6 {
                decoded.src_mac = Some(read_mac(data, 12, "LinuxSLL2")?);
            }
            let after_sll2 = data.get(20..).ok_or(DecodeError::Truncated {
                layer: "LinuxSLL2",
                needed: 20,
                actual: data.len(),
            })?;
            let (ether_type, l3_payload) =
                strip_vlans(initial_ether_type, after_sll2, &mut decoded.vlan_ids)?;
            let l2_len = data.len().saturating_sub(l3_payload.len());
            decoded.layer_offsets.l2_len = l2_len;
            decoded.layer_offsets.l3_offset = l2_len;
            dissect_ether_payload(data, ether_type, l3_payload, &mut decoded)?;
        }
        LinkType::RawIp => {
            let sliced = SlicedPacket::from_ip(data)
                .map_err(|e| DecodeError::MalformedHeader(format!("{e:?}")))?;
            populate_from_sliced(data, sliced, &mut decoded)?;
        }
        other @ LinkType::Other(_) => {
            return Err(DecodeError::UnsupportedLinkType(other));
        }
    }

    Ok(decoded)
}

fn dissect_ether_payload(
    raw_frame: &[u8],
    ether_type: u16,
    l3_payload: &[u8],
    decoded: &mut DecodedPacket,
) -> Result<(), DecodeError> {
    if ether_type == ETHERTYPE_ARP {
        let arp = parse_arp(l3_payload)?;
        decoded.layer_offsets.l3_len = 28usize.min(l3_payload.len());
        let l3_end = decoded
            .layer_offsets
            .l3_offset
            .saturating_add(decoded.layer_offsets.l3_len);
        decoded.layer_offsets.l4_offset = l3_end;
        decoded.layer_offsets.payload_offset = l3_end;
        decoded.network = Some(NetworkInfo::Arp(arp));
        return Ok(());
    }
    if ether_type == ETHERTYPE_IPV4 || ether_type == ETHERTYPE_IPV6 {
        let sliced = SlicedPacket::from_ether_type(EtherType(ether_type), l3_payload)
            .map_err(|e| DecodeError::MalformedHeader(format!("{e:?}")))?;
        populate_from_sliced(raw_frame, sliced, decoded)?;
        return Ok(());
    }
    decoded.layer_offsets.payload_offset = decoded.layer_offsets.l2_len;
    decoded.layer_offsets.payload_len = l3_payload.len();
    decoded.payload = l3_payload.to_vec();
    Ok(())
}
