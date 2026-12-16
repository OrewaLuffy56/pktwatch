use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pcap::{Active, Capture, ConnectionStatus, Device};

use super::{
    BackpressurePolicy, CaptureError, LinkType, MergedPacketSource, PacketSource, RawPacket,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureDeviceInfo {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<String>,
    pub is_up: bool,
    pub is_running: bool,
    pub is_loopback: bool,
    pub is_connected: bool,
    pub is_default_route: bool,
}

/// Ensures Windows Npcap DLL search path (`C:\Windows\System32\Npcap`) is registered and
/// `wpcap.dll` can be loaded before any `pcap::*` API is invoked (prevents `/DELAYLOAD` crash).
pub fn ensure_npcap_ready() -> Result<(), CaptureError> {
    #[cfg(target_os = "windows")]
    {
        use std::path::Path;
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{LoadLibraryW, SetDllDirectoryW};

        let npcap_dir = Path::new(r"C:\Windows\System32\Npcap");
        if npcap_dir.is_dir() {
            let wide_dir: Vec<u16> = r"C:\Windows\System32\Npcap"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let _ = SetDllDirectoryW(wide_dir.as_ptr());
            }
        }

        let wpcap_wide: Vec<u16> = "wpcap.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe { LoadLibraryW(wpcap_wide.as_ptr()) };
        if handle.is_null() {
            return Err(CaptureError::NpcapUnavailable(
                "wpcap.dll not found. Install Npcap (WinPcap API-compatible mode) from https://npcap.com/ or run offline replay (`pktwatch <file.pcap>`).".to_string(),
            ));
        }
        unsafe {
            let _ = FreeLibrary(handle);
        }
    }
    Ok(())
}

pub fn parse_proc_net_route_default(content: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(iface) = cols.next() else {
            continue;
        };
        let Some(dest) = cols.next() else {
            continue;
        };
        let Some(_gateway) = cols.next() else {
            continue;
        };
        let Some(flags_str) = cols.next() else {
            continue;
        };
        let Some(_refcnt) = cols.next() else {
            continue;
        };
        let Some(_use_cnt) = cols.next() else {
            continue;
        };
        let Some(metric_str) = cols.next() else {
            continue;
        };
        let Some(mask) = cols.next() else {
            continue;
        };

        if dest != "00000000" || mask != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_str, 16) else {
            continue;
        };
        // RTF_UP (0x1)
        if (flags & 0x1) == 0 {
            continue;
        }
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        let replace = match &best {
            None => true,
            Some((best_metric, _)) => metric < *best_metric,
        };
        if replace {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, iface)| iface)
}

fn detect_default_route_iface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            return parse_proc_net_route_default(&content);
        }
    }
    None
}

fn is_pseudo_or_virtual(name: &str) -> bool {
    matches!(
        name,
        "any" | "nflog" | "nfqueue" | "dbus-system" | "dbus-session"
    ) || name.starts_with("bluetooth")
}

pub fn list_capture_devices() -> Result<Vec<CaptureDeviceInfo>, CaptureError> {
    ensure_npcap_ready()?;
    let default_iface = detect_default_route_iface();
    let devices = Device::list()?;

    let mut out: Vec<CaptureDeviceInfo> = devices
        .into_iter()
        .map(|d| {
            let is_default_route = default_iface.as_deref() == Some(d.name.as_str());
            let is_connected = d.flags.connection_status == ConnectionStatus::Connected;
            let addresses = d
                .addresses
                .into_iter()
                .map(|a| a.addr.to_string())
                .collect();
            CaptureDeviceInfo {
                name: d.name,
                description: d.desc,
                addresses,
                is_up: d.flags.is_up(),
                is_running: d.flags.is_running(),
                is_loopback: d.flags.is_loopback(),
                is_connected,
                is_default_route,
            }
        })
        .collect();

    out.sort_by(|a, b| device_rank(a).cmp(&device_rank(b)));

    Ok(out)
}

fn device_rank(d: &CaptureDeviceInfo) -> (u8, u8, u8, u8, u8, &str) {
    (
        u8::from(!d.is_default_route),
        u8::from(d.is_loopback),
        u8::from(is_pseudo_or_virtual(&d.name)),
        u8::from(!(d.is_up && d.is_running)),
        u8::from(d.addresses.is_empty()),
        d.name.as_str(),
    )
}

pub fn select_default_interface() -> Result<String, CaptureError> {
    let devices = list_capture_devices()?;
    if let Some(dev) = devices.iter().find(|d| d.is_default_route) {
        return Ok(dev.name.clone());
    }
    if let Some(dev) = devices.iter().find(|d| {
        !d.is_loopback
            && !is_pseudo_or_virtual(&d.name)
            && d.is_up
            && d.is_running
            && !d.addresses.is_empty()
    }) {
        return Ok(dev.name.clone());
    }
    if let Some(dev) = devices
        .iter()
        .find(|d| !d.is_loopback && !is_pseudo_or_virtual(&d.name) && d.is_up)
    {
        return Ok(dev.name.clone());
    }
    if let Some(dev) = devices.iter().find(|d| d.is_up && d.is_running) {
        return Ok(dev.name.clone());
    }
    if let Some(first) = devices.first() {
        return Ok(first.name.clone());
    }
    if let Ok(Some(dev)) = Device::lookup() {
        return Ok(dev.name);
    }
    Err(CaptureError::NoInterfaceAvailable)
}

pub fn deduplicate_interfaces(interfaces: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for iface in interfaces {
        let trimmed = iface.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn open_live_capture_sources(
    interfaces: &[String],
    bpf: Option<&str>,
    stop: Arc<AtomicBool>,
) -> Result<(Box<dyn PacketSource>, String), CaptureError> {
    ensure_npcap_ready()?;
    let dedup = deduplicate_interfaces(interfaces);
    if dedup.is_empty() {
        return Err(CaptureError::InvalidInterface(
            "at least one interface name is required".to_string(),
        ));
    }
    if dedup.len() == 1 {
        let iface = &dedup[0];
        let src = LivePcapSource::open(iface, bpf, stop)?;
        return Ok((Box::new(src), iface.clone()));
    }

    let mut sources: Vec<Box<dyn PacketSource>> = Vec::with_capacity(dedup.len());
    for iface in &dedup {
        let src = LivePcapSource::open(iface, bpf, Arc::clone(&stop))?;
        sources.push(Box::new(src));
    }
    let label = dedup.join("+");
    let merged = MergedPacketSource::new(sources, stop, BackpressurePolicy::DropAndCount);
    Ok((Box::new(merged), label))
}

pub struct LivePcapSource {
    capture: Capture<Active>,
    interface_name: String,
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
        ensure_npcap_ready()?;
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
            interface_name: interface.to_string(),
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
                        interface: Some(self.interface_name.clone()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_interfaces_preserving_order() {
        let input = vec![
            "wlan0".to_string(),
            " ".to_string(),
            "tailscale0".to_string(),
            "wlan0".to_string(),
            "eth0".to_string(),
            "tailscale0".to_string(),
        ];
        assert_eq!(
            deduplicate_interfaces(&input),
            vec!["wlan0", "tailscale0", "eth0"]
        );
    }

    #[test]
    fn parses_proc_net_route_default_by_lowest_metric() {
        let route_table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_proc_net_route_default(route_table).as_deref(),
            Some("eth0")
        );
    }
}
