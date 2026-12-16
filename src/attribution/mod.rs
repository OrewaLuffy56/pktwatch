pub mod macos;
pub mod procfs;
pub mod windows;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "macos")]
use macos::MacosAttributor;
#[cfg(target_os = "linux")]
use procfs::ProcfsAttributor;
#[cfg(target_os = "windows")]
use windows::WindowsAttributor;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum L4Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub exe_path: Option<String>,
    pub cmdline: Option<String>,
}

pub trait ProcessAttributor: Send + Sync {
    fn resolve(&self, proto: L4Proto, local_ip: IpAddr, local_port: u16) -> Option<ProcessInfo>;

    fn is_system_attributor(&self) -> bool {
        false
    }
}

pub(crate) fn is_multicast_broadcast_or_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
            } else {
                v6.is_unspecified() || v6.is_multicast()
            }
        }
    }
}

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub(crate) fn collect_concrete_bound_ips<T>(
    sockets: &HashMap<(L4Proto, IpAddr, u16), T>,
) -> HashSet<IpAddr> {
    let mut bound = HashSet::new();
    for &(_proto, ip, _port) in sockets.keys() {
        let norm = normalize_ip(ip);
        if !is_multicast_broadcast_or_unspecified(norm) {
            bound.insert(norm);
        }
    }
    bound
}

#[allow(dead_code)]
pub(crate) fn is_verified_local_host_ip(
    local_ip: IpAddr,
    bound_ips: &HashSet<IpAddr>,
    iface_ips: &HashSet<IpAddr>,
) -> bool {
    if is_multicast_broadcast_or_unspecified(local_ip) {
        return false;
    }
    let norm = normalize_ip(local_ip);
    norm.is_loopback()
        || bound_ips.contains(&norm)
        || bound_ips.contains(&local_ip)
        || iface_ips.contains(&norm)
        || iface_ips.contains(&local_ip)
}

pub(crate) fn lookup_socket_wildcard<T: Clone>(
    sockets: &HashMap<(L4Proto, IpAddr, u16), T>,
    proto: L4Proto,
    local_ip: IpAddr,
    local_port: u16,
    allow_wildcard: bool,
) -> Option<T> {
    if is_multicast_broadcast_or_unspecified(local_ip) {
        return None;
    }
    if let Some(entry) = sockets.get(&(proto, local_ip, local_port)) {
        return Some(entry.clone());
    }
    match local_ip {
        IpAddr::V4(v4) => {
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            if let Some(entry) = sockets.get(&(proto, mapped, local_port)) {
                return Some(entry.clone());
            }
            if !allow_wildcard {
                return None;
            }
            if let Some(entry) =
                sockets.get(&(proto, IpAddr::V4(Ipv4Addr::UNSPECIFIED), local_port))
            {
                return Some(entry.clone());
            }
            sockets
                .get(&(proto, IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port))
                .cloned()
        }
        IpAddr::V6(_) => {
            if !allow_wildcard {
                return None;
            }
            sockets
                .get(&(proto, IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port))
                .cloned()
        }
    }
}

/// Offline replay attributor: never attributes historical PCAP sockets to live host PIDs.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAttributor;

impl ProcessAttributor for NoopAttributor {
    fn resolve(&self, _proto: L4Proto, _local_ip: IpAddr, _local_port: u16) -> Option<ProcessInfo> {
        None
    }
}

pub fn default_attributor(is_live: bool) -> Arc<dyn ProcessAttributor> {
    #[cfg(target_os = "linux")]
    if is_live {
        return Arc::new(ProcfsAttributor::new());
    }
    #[cfg(target_os = "macos")]
    if is_live {
        return Arc::new(MacosAttributor::new());
    }
    #[cfg(target_os = "windows")]
    if is_live {
        return Arc::new(WindowsAttributor::new());
    }
    let _ = is_live;
    Arc::new(NoopAttributor)
}
