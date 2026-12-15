pub mod procfs;

use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use procfs::ProcfsAttributor;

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
    let _ = is_live;
    Arc::new(NoopAttributor)
}
