pub mod macos;
pub mod procfs;
pub mod windows;

use std::collections::HashMap;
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
}

pub(crate) fn lookup_socket_wildcard<T: Clone>(
    sockets: &HashMap<(L4Proto, IpAddr, u16), T>,
    proto: L4Proto,
    local_ip: IpAddr,
    local_port: u16,
) -> Option<T> {
    if let Some(entry) = sockets.get(&(proto, local_ip, local_port)) {
        return Some(entry.clone());
    }
    match local_ip {
        IpAddr::V4(v4) => {
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            if let Some(entry) = sockets.get(&(proto, mapped, local_port)) {
                return Some(entry.clone());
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
        IpAddr::V6(_) => sockets
            .get(&(proto, IpAddr::V6(Ipv6Addr::UNSPECIFIED), local_port))
            .cloned(),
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
