use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pcap::{Active, Capture};

use super::{CaptureError, LinkType, PacketSource, RawPacket};

pub struct LivePcapSource {
    capture: Capture<Active>,
    link_type: LinkType,
    stop: Arc<AtomicBool>,
    packet_index: u64,
}

impl LivePcapSource {
    pub fn open(
        interface: &str,
        bpf: Option<&str>,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, CaptureError> {
        let mut capture = Capture::from_device(interface)?
            .promisc(true)
            .snaplen(65535)
            .timeout(100)
            .open()?;

        if let Some(expr) = bpf {
            if !expr.trim().is_empty() {
                capture.filter(expr, true)?;
            }
        }

        let dl = u32::try_from(capture.get_datalink().0).unwrap_or(1);
        let link_type = LinkType::from_u32(dl);

        Ok(Self {
            capture,
            link_type,
            stop,
            packet_index: 0,
        })
    }
}

impl PacketSource for LivePcapSource {
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        while !self.stop.load(Ordering::Relaxed) {
            match self.capture.next_packet() {
                Ok(pkt) => {
                    let idx = self.packet_index;
                    self.packet_index = self.packet_index.saturating_add(1);

                    #[allow(clippy::useless_conversion)]
                    let secs = i64::from(pkt.header.ts.tv_sec);
                    #[allow(clippy::useless_conversion)]
                    let usecs = i64::from(pkt.header.ts.tv_usec);
                    let sec_ns = secs
                        .checked_mul(1_000_000_000)
                        .ok_or(CaptureError::TimestampOverflow)?;
                    let usec_ns = usecs
                        .checked_mul(1_000)
                        .ok_or(CaptureError::TimestampOverflow)?;
                    let timestamp_ns = sec_ns
                        .checked_add(usec_ns)
                        .ok_or(CaptureError::TimestampOverflow)?;

                    return Ok(Some(RawPacket {
                        index: idx,
                        timestamp_ns,
                        link_type: self.link_type,
                        orig_len: pkt.header.len,
                        data: pkt.data.to_vec(),
                    }));
                }
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(pcap::Error::NoMorePackets) => return Ok(None),
                Err(e) => return Err(CaptureError::Live(e)),
            }
        }
        Ok(None)
    }
}
