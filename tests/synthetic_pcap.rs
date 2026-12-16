use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use pcap_file::DataLink;

#[derive(Debug, Clone, Copy)]
pub struct TcpOpts {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8, // bitmask: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
    pub window: u16,
}

impl Default for TcpOpts {
    fn default() -> Self {
        Self {
            src_port: 50000,
            dst_port: 443,
            seq: 1,
            ack: 0,
            flags: 0x10,
            window: 65535,
        }
    }
}

pub fn build_tcp_segment(opts: TcpOpts, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20 + payload.len());
    buf.extend_from_slice(&opts.src_port.to_be_bytes());
    buf.extend_from_slice(&opts.dst_port.to_be_bytes());
    buf.extend_from_slice(&opts.seq.to_be_bytes());
    buf.extend_from_slice(&opts.ack.to_be_bytes());
    buf.push(0x50); // data offset = 5 (20 bytes)
    buf.push(opts.flags);
    buf.extend_from_slice(&opts.window.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
    buf.extend_from_slice(payload);
    buf
}

pub fn build_udp_datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum
    buf.extend_from_slice(payload);
    buf
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        let word = u16::from_be_bytes(*chunk);
        sum = sum.saturating_add(u32::from(word));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_payload: &[u8]) -> Vec<u8> {
    let total_len = u16::try_from(20 + l4_payload.len()).unwrap_or(u16::MAX);
    let mut hdr = [0u8; 20];
    hdr[0] = 0x45; // version 4, IHL 5
    hdr[1] = 0x00;
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&1u16.to_be_bytes()); // identification
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    hdr[8] = 64; // TTL
    hdr[9] = proto;
    hdr[10..12].copy_from_slice(&0u16.to_be_bytes());
    hdr[12..16].copy_from_slice(&src.octets());
    hdr[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut out = Vec::with_capacity(20 + l4_payload.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(l4_payload);
    out
}

pub fn build_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, l4_payload: &[u8]) -> Vec<u8> {
    let payload_len = u16::try_from(l4_payload.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(40 + l4_payload.len());
    out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // v6
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.push(next_hdr);
    out.push(64); // hop limit
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    out.extend_from_slice(l4_payload);
    out
}

pub fn build_ethernet_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    ether_type: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&ether_type.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn build_vlan_ethernet_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    vlan_id: u16,
    inner_ether_type: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(18 + payload.len());
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&0x8100u16.to_be_bytes());
    out.extend_from_slice(&(vlan_id & 0x0FFF).to_be_bytes());
    out.extend_from_slice(&inner_ether_type.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn build_sll_frame(src_mac: [u8; 6], ether_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&0u16.to_be_bytes()); // packet type: unicast to us
    out.extend_from_slice(&1u16.to_be_bytes()); // ARPHRD_ETHER
    out.extend_from_slice(&6u16.to_be_bytes()); // addr len
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&[0u8; 2]); // pad to 8 bytes
    out.extend_from_slice(&ether_type.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn build_sll2_frame(src_mac: [u8; 6], ether_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + payload.len());
    out.extend_from_slice(&ether_type.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&1u32.to_be_bytes()); // interface index
    out.extend_from_slice(&1u16.to_be_bytes()); // ARPHRD_ETHER
    out.push(0); // packet type
    out.push(6); // addr len
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&[0u8; 2]); // pad to 8 bytes
    out.extend_from_slice(payload);
    out
}

pub fn build_arp_payload(
    operation: u16,
    sender_mac: [u8; 6],
    sender_ip: Ipv4Addr,
    target_mac: [u8; 6],
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    out.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    out.push(6);
    out.push(4);
    out.extend_from_slice(&operation.to_be_bytes());
    out.extend_from_slice(&sender_mac);
    out.extend_from_slice(&sender_ip.octets());
    out.extend_from_slice(&target_mac);
    out.extend_from_slice(&target_ip.octets());
    out
}

pub fn write_pcap_file(path: &Path, datalink: DataLink, packets: &[(i64, Vec<u8>)]) {
    let header = PcapHeader {
        datalink,
        ..PcapHeader::default()
    };
    let file = std::fs::File::create(path).expect("create test pcap");
    let mut writer = PcapWriter::with_header(file, header).expect("create pcap writer");
    for (ts_ns, data) in packets {
        let secs = u64::try_from(*ts_ns / 1_000_000_000).unwrap_or(0);
        let nanos = u32::try_from(*ts_ns % 1_000_000_000).unwrap_or(0);
        let pkt = PcapPacket::new(
            Duration::new(secs, nanos),
            u32::try_from(data.len()).unwrap_or(u32::MAX),
            data,
        );
        writer.write_packet(&pkt).expect("write test packet");
    }
}

#[derive(Debug, Clone)]
pub enum TlsExtSpec {
    Sni(String),
    SupportedGroups(Vec<u16>),
    SignatureAlgorithms(Vec<u16>),
    Alpn(Vec<Vec<u8>>),
    SupportedVersions(Vec<u16>),
    KeyShare(Vec<(u16, usize)>),
    Raw(u16, Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct ClientHelloSpec {
    pub record_version: u16,
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<TlsExtSpec>,
}

fn push_len_u16(out: &mut Vec<u8>, data: &[u8]) {
    let len = u16::try_from(data.len()).expect("len u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
}

fn push_len_u8(out: &mut Vec<u8>, data: &[u8]) {
    let len = u8::try_from(data.len()).expect("len u8");
    out.push(len);
    out.extend_from_slice(data);
}

fn encode_ext(ext: &TlsExtSpec) -> (u16, Vec<u8>) {
    match ext {
        TlsExtSpec::Sni(host) => {
            let mut entry = Vec::new();
            entry.push(0); // host_name
            push_len_u16(&mut entry, host.as_bytes());
            let mut list = Vec::new();
            push_len_u16(&mut list, &entry);
            (0x0000, list)
        }
        TlsExtSpec::SupportedGroups(groups) => {
            let mut inner = Vec::with_capacity(groups.len() * 2);
            for g in groups {
                inner.extend_from_slice(&g.to_be_bytes());
            }
            let mut list = Vec::new();
            push_len_u16(&mut list, &inner);
            (0x000a, list)
        }
        TlsExtSpec::SignatureAlgorithms(algs) => {
            let mut inner = Vec::with_capacity(algs.len() * 2);
            for a in algs {
                inner.extend_from_slice(&a.to_be_bytes());
            }
            let mut list = Vec::new();
            push_len_u16(&mut list, &inner);
            (0x000d, list)
        }
        TlsExtSpec::Alpn(protos) => {
            let mut inner = Vec::new();
            for p in protos {
                push_len_u8(&mut inner, p);
            }
            let mut list = Vec::new();
            push_len_u16(&mut list, &inner);
            (0x0010, list)
        }
        TlsExtSpec::SupportedVersions(vers) => {
            let mut inner = Vec::with_capacity(vers.len() * 2);
            for v in vers {
                inner.extend_from_slice(&v.to_be_bytes());
            }
            let mut list = Vec::new();
            push_len_u8(&mut list, &inner);
            (0x002b, list)
        }
        TlsExtSpec::KeyShare(entries) => {
            let mut inner = Vec::new();
            for &(group, key_len) in entries {
                inner.extend_from_slice(&group.to_be_bytes());
                let klen = u16::try_from(key_len).expect("key len u16");
                inner.extend_from_slice(&klen.to_be_bytes());
                inner.resize(inner.len() + key_len, 0xAB);
            }
            let mut list = Vec::new();
            push_len_u16(&mut list, &inner);
            (0x0033, list)
        }
        TlsExtSpec::Raw(ext_type, data) => (*ext_type, data.clone()),
    }
}

pub fn build_tls_client_hello_record(spec: &ClientHelloSpec) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&spec.legacy_version.to_be_bytes());
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0); // session_id len

    let mut cipher_bytes = Vec::with_capacity(spec.cipher_suites.len() * 2);
    for c in &spec.cipher_suites {
        cipher_bytes.extend_from_slice(&c.to_be_bytes());
    }
    push_len_u16(&mut body, &cipher_bytes);

    body.push(1); // compression methods len
    body.push(0); // null compression

    let mut exts_bytes = Vec::new();
    for ext in &spec.extensions {
        let (ext_type, ext_data) = encode_ext(ext);
        exts_bytes.extend_from_slice(&ext_type.to_be_bytes());
        push_len_u16(&mut exts_bytes, &ext_data);
    }
    push_len_u16(&mut body, &exts_bytes);

    wrap_tls_handshake_record(spec.record_version, 0x01, &body)
}

pub fn build_tls_server_hello_record(
    record_version: u16,
    legacy_version: u16,
    random: [u8; 32],
    cipher_suite: u16,
    selected_version: Option<u16>,
    key_share: Option<(u16, Option<usize>)>, // None len => 2-byte HRR selected_group
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&legacy_version.to_be_bytes());
    body.extend_from_slice(&random);
    body.push(0); // session_id len
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0); // compression method

    let mut exts = Vec::new();
    if let Some(ver) = selected_version {
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&ver.to_be_bytes());
    }
    if let Some((group, maybe_klen)) = key_share {
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        match maybe_klen {
            None => {
                // HRR SelectedGroup (2 bytes)
                exts.extend_from_slice(&2u16.to_be_bytes());
                exts.extend_from_slice(&group.to_be_bytes());
            }
            Some(klen) => {
                let ext_len = u16::try_from(4 + klen).expect("ext len");
                exts.extend_from_slice(&ext_len.to_be_bytes());
                exts.extend_from_slice(&group.to_be_bytes());
                let kl = u16::try_from(klen).expect("key len");
                exts.extend_from_slice(&kl.to_be_bytes());
                exts.resize(exts.len() + klen, 0xCD);
            }
        }
    }
    if !exts.is_empty() {
        push_len_u16(&mut body, &exts);
    }

    wrap_tls_handshake_record(record_version, 0x02, &body)
}

fn wrap_tls_handshake_record(record_version: u16, msg_type: u8, body: &[u8]) -> Vec<u8> {
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(msg_type);
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&record_version.to_be_bytes());
    let rec_len = u16::try_from(hs.len()).expect("record len <= u16");
    rec.extend_from_slice(&rec_len.to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn encode_dns_name(domain: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in domain.split('.').filter(|l| !l.is_empty()) {
        let len = u8::try_from(label.len()).expect("dns label len <= 63");
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

pub fn build_dns_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_dns_name(domain));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

pub fn build_dns_a_response(id: u16, domain: &str, answer_ip: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&1u16.to_be_bytes()); // ancount
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_dns_name(domain));
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
                                                // Answer using compression pointer 0xC00C pointing to question name at offset 12
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL
    out.extend_from_slice(&4u16.to_be_bytes()); // rdlength
    out.extend_from_slice(&answer_ip.octets());
    out
}
