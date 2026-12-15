use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
use pcap_file::pcapng::{Block, PcapNgReader};
use pcap_file::DataLink;

use super::{CaptureError, LinkType, PacketSource, RawPacket};

#[derive(Debug, Clone, Copy)]
struct InterfaceMeta {
    link_type: LinkType,
    ts_resol_ns: i64,
}

enum ReaderBackend<R: Read> {
    Pcap(PcapReader<R>),
    PcapNg {
        reader: PcapNgReader<R>,
        interfaces: Vec<InterfaceMeta>,
    },
}

pub struct OfflinePcapSource<R: Read + Send = BufReader<File>> {
    backend: ReaderBackend<R>,
    primary_link_type: LinkType,
    packet_index: u64,
}

impl OfflinePcapSource<BufReader<File>> {
    pub fn from_path(path: &Path) -> Result<Self, CaptureError> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        Self::from_seekable_reader(reader)
    }
}

impl<R: Read + Seek + Send> OfflinePcapSource<R> {
    pub fn from_seekable_reader(mut reader: R) -> Result<Self, CaptureError> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        reader.seek(SeekFrom::Start(0))?;

        match magic {
            // PCAPNG Section Header Block magic (endian-agnostic palindrome 0x0a0d0d0a)
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                let ng = PcapNgReader::new(reader)
                    .map_err(|e| CaptureError::PcapFormat(e.to_string()))?;
                let interfaces = Vec::new();
                let primary_link_type = LinkType::Ethernet;
                Ok(Self {
                    backend: ReaderBackend::PcapNg {
                        reader: ng,
                        interfaces,
                    },
                    primary_link_type,
                    packet_index: 0,
                })
            }
            // Standard microsecond or nanosecond PCAP magics (LE or BE)
            [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d] => {
                let pcap_reader = PcapReader::new(reader)
                    .map_err(|e| CaptureError::PcapFormat(e.to_string()))?;
                let primary_link_type = datalink_to_link_type(pcap_reader.header().datalink);
                Ok(Self {
                    backend: ReaderBackend::Pcap(pcap_reader),
                    primary_link_type,
                    packet_index: 0,
                })
            }
            _ => Err(CaptureError::UnsupportedFormat),
        }
    }
}

fn datalink_to_link_type(dl: DataLink) -> LinkType {
    LinkType::from_u32(u32::from(dl))
}

fn duration_to_ns(ts: Duration) -> Result<i64, CaptureError> {
    let secs = i64::try_from(ts.as_secs()).map_err(|_| CaptureError::TimestampOverflow)?;
    let sec_ns = secs
        .checked_mul(1_000_000_000)
        .ok_or(CaptureError::TimestampOverflow)?;
    let sub_ns = i64::from(ts.subsec_nanos());
    sec_ns
        .checked_add(sub_ns)
        .ok_or(CaptureError::TimestampOverflow)
}

fn parse_ts_resol_ns(options: &[InterfaceDescriptionOption<'_>]) -> i64 {
    for opt in options {
        if let InterfaceDescriptionOption::IfTsResol(val) = opt {
            let b = *val;
            if (b & 0x80) == 0 {
                let exp = u32::from(b & 0x7F);
                if exp <= 9 {
                    let pow = 10_i64.saturating_pow(9 - exp);
                    return pow.max(1);
                }
                return 1;
            } else {
                let exp = u32::from(b & 0x7F);
                if exp <= 30 {
                    let denom = 1_i64 << exp;
                    return (1_000_000_000 / denom).max(1);
                }
                return 1;
            }
        }
    }
    1_000 // Default 10^-6s = 1,000 ns
}

impl<R: Read + Send> PacketSource for OfflinePcapSource<R> {
    fn link_type(&self) -> LinkType {
        self.primary_link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        match &mut self.backend {
            ReaderBackend::Pcap(reader) => match reader.next_packet() {
                Some(Ok(pkt)) => {
                    let idx = self.packet_index;
                    self.packet_index = self.packet_index.saturating_add(1);
                    let timestamp_ns = duration_to_ns(pkt.timestamp)?;
                    Ok(Some(RawPacket {
                        index: idx,
                        timestamp_ns,
                        link_type: self.primary_link_type,
                        orig_len: pkt.orig_len,
                        data: pkt.data.into_owned(),
                    }))
                }
                Some(Err(e)) => Err(CaptureError::PcapFormat(e.to_string())),
                None => Ok(None),
            },
            ReaderBackend::PcapNg { reader, interfaces } => loop {
                match reader.next_block() {
                    Some(Ok(block)) => match block {
                        Block::InterfaceDescription(idb) => {
                            let lt = datalink_to_link_type(idb.linktype);
                            let ts_resol_ns = parse_ts_resol_ns(&idb.options);
                            if interfaces.is_empty() {
                                self.primary_link_type = lt;
                            }
                            interfaces.push(InterfaceMeta {
                                link_type: lt,
                                ts_resol_ns,
                            });
                        }
                        Block::EnhancedPacket(epb) => {
                            let idx = self.packet_index;
                            self.packet_index = self.packet_index.saturating_add(1);
                            let meta = interfaces
                                .get(epb.interface_id as usize)
                                .copied()
                                .unwrap_or(InterfaceMeta {
                                    link_type: self.primary_link_type,
                                    ts_resol_ns: 1_000,
                                });
                            let raw_ts = i64::try_from(epb.timestamp.as_nanos())
                                .unwrap_or(i64::MAX);
                            let _ = meta.ts_resol_ns;
                            return Ok(Some(RawPacket {
                                index: idx,
                                timestamp_ns: raw_ts,
                                link_type: meta.link_type,
                                orig_len: epb.original_len,
                                data: epb.data.into_owned(),
                            }));
                        }
                        Block::SimplePacket(spb) => {
                            let idx = self.packet_index;
                            self.packet_index = self.packet_index.saturating_add(1);
                            let lt = interfaces
                                .first()
                                .map(|m| m.link_type)
                                .unwrap_or(self.primary_link_type);
                            return Ok(Some(RawPacket {
                                index: idx,
                                timestamp_ns: 0,
                                link_type: lt,
                                orig_len: spb.original_len,
                                data: spb.data.into_owned(),
                            }));
                        }
                        _ => continue,
                    },
                    Some(Err(e)) => return Err(CaptureError::PcapFormat(e.to_string())),
                    None => return Ok(None),
                }
            },
        }
    }
}
