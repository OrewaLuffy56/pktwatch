use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr};
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::sync::Mutex;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use crate::attribution::{
    collect_concrete_bound_ips, is_verified_local_host_ip, ProcessAttributor,
};
use crate::attribution::{lookup_socket_wildcard, L4Proto, ProcessInfo};
#[cfg(target_os = "macos")]
use crate::incident::topology::detect_live_local_ips;

#[cfg(target_os = "macos")]
const DEFAULT_MACOS_TTL: Duration = Duration::from_secs(2);
const MAX_CACHED_SOCKETS: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsofSocketEntry {
    pub proto: L4Proto,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub pid: u32,
    pub uid: u32,
    pub comm: String,
    pub exe_path: Option<String>,
}

/// Parses `lsof -nP -iTCP -iUDP -F pcuTPn` machine-readable output into socket ownership entries.
/// Unconditional so pure-Rust parsing tests execute on all OS targets.
pub fn parse_lsof_machine_output(output: &str) -> Vec<LsofSocketEntry> {
    let mut entries = Vec::new();
    let mut current_pid: Option<u32> = None;
    let mut current_uid: u32 = u32::MAX;
    let mut current_comm = String::new();
    let mut fd_proto: Option<L4Proto> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some(tag) = line.as_bytes().first().copied() else {
            continue;
        };
        let rest = line.get(1..).unwrap_or("");
        match tag {
            b'p' => {
                current_pid = rest.parse::<u32>().ok();
                current_uid = u32::MAX;
                current_comm.clear();
                fd_proto = None;
            }
            b'u' => {
                if let Ok(uid) = rest.parse::<u32>() {
                    current_uid = uid;
                }
            }
            b'c' => {
                current_comm = rest.to_string();
            }
            b'f' => {
                fd_proto = None;
            }
            b'P' => {
                fd_proto = match rest.to_ascii_uppercase().as_str() {
                    "TCP" => Some(L4Proto::Tcp),
                    "UDP" => Some(L4Proto::Udp),
                    _ => None,
                };
            }
            b't' => {
                if rest.eq_ignore_ascii_case("IPv4") || rest.eq_ignore_ascii_case("IPv6") {
                    // Valid IP socket family; protocol set by 'P' record.
                }
            }
            b'n' => {
                let (Some(pid), Some(proto)) = (current_pid, fd_proto) else {
                    continue;
                };
                if let Some((local_ip, local_port)) = parse_lsof_endpoint(rest) {
                    if entries.len() >= MAX_CACHED_SOCKETS {
                        break;
                    }
                    let comm = if current_comm.is_empty() {
                        format!("pid_{pid}")
                    } else {
                        current_comm.clone()
                    };
                    entries.push(LsofSocketEntry {
                        proto,
                        local_ip,
                        local_port,
                        pid,
                        uid: current_uid,
                        comm,
                        exe_path: None,
                    });
                }
            }
            _ => {}
        }
    }

    entries
}

/// Parses an `lsof` `n` field such as:
/// - `192.168.1.10:51234->93.184.216.34:443`
/// - `*:443`
/// - `[::1]:5353`
/// - `[fe80::1%en0]:5353->[fe80::2%en0]:5353`
/// - `*:*` -> `None`
pub fn parse_lsof_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    let local_part = raw.split("->").next()?.trim();
    if local_part.is_empty() {
        return None;
    }

    if let Some(after_bracket) = local_part.strip_prefix('[') {
        let close_idx = after_bracket.find(']')?;
        let host_raw = after_bracket.get(..close_idx)?;
        let port_raw = after_bracket.get(close_idx.saturating_add(1)..)?;
        let port_str = port_raw.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        let host_no_zone = host_raw.split('%').next()?;
        let v6: Ipv6Addr = host_no_zone.parse().ok()?;
        return Some((IpAddr::V6(v6), port));
    }

    let colon_idx = local_part.rfind(':')?;
    let host_raw = local_part.get(..colon_idx)?;
    let port_str = local_part.get(colon_idx.saturating_add(1)..)?;
    let port = port_str.parse::<u16>().ok()?;
    if host_raw == "*" {
        return Some((IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port));
    }
    let ip: IpAddr = host_raw.split('%').next()?.parse().ok()?;
    Some((ip, port))
}

pub fn index_lsof_entries(
    entries: Vec<LsofSocketEntry>,
) -> HashMap<(L4Proto, IpAddr, u16), LsofSocketEntry> {
    let mut map = HashMap::new();
    for entry in entries {
        if map.len() >= MAX_CACHED_SOCKETS {
            break;
        }
        map.insert((entry.proto, entry.local_ip, entry.local_port), entry);
    }
    map
}

pub fn resolve_lsof_entry_with_wildcard(
    sockets: &HashMap<(L4Proto, IpAddr, u16), LsofSocketEntry>,
    proto: L4Proto,
    local_ip: IpAddr,
    local_port: u16,
    allow_wildcard: bool,
) -> Option<ProcessInfo> {
    let entry = lookup_socket_wildcard(sockets, proto, local_ip, local_port, allow_wildcard)?;
    Some(ProcessInfo {
        pid: entry.pid,
        uid: if entry.uid == u32::MAX { 0 } else { entry.uid },
        comm: entry.comm,
        exe_path: entry.exe_path,
        cmdline: None,
    })
}

pub fn resolve_lsof_entry(
    sockets: &HashMap<(L4Proto, IpAddr, u16), LsofSocketEntry>,
    proto: L4Proto,
    local_ip: IpAddr,
    local_port: u16,
) -> Option<ProcessInfo> {
    resolve_lsof_entry_with_wildcard(sockets, proto, local_ip, local_port, true)
}

#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
struct MacosCache {
    last_refresh: Option<Instant>,
    sockets: HashMap<(L4Proto, IpAddr, u16), LsofSocketEntry>,
    bound_ips: HashSet<IpAddr>,
    iface_ips: HashSet<IpAddr>,
}

#[cfg(target_os = "macos")]
pub struct MacosAttributor {
    ttl: Duration,
    cache: Mutex<MacosCache>,
}

#[cfg(target_os = "macos")]
impl Default for MacosAttributor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl MacosAttributor {
    pub fn new() -> Self {
        Self {
            ttl: DEFAULT_MACOS_TTL,
            cache: Mutex::new(MacosCache::default()),
        }
    }

    fn pid_exe_path(pid: u32) -> Option<String> {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return None;
        };
        let cap = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?;
        if cap == 0 || cap > 8192 {
            return None;
        }
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` is a contiguous writable byte buffer of `cap` bytes owned by this function.
        let written = unsafe {
            libc::proc_pidpath(pid_i32, buf.as_mut_ptr().cast::<libc::c_void>(), cap as u32)
        };
        if written <= 0 {
            return None;
        }
        let slice = buf.get(..written as usize)?;
        let path = String::from_utf8_lossy(slice)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        (!path.is_empty()).then_some(path)
    }

    fn refresh_cache(&self, cache: &mut MacosCache) {
        let now = Instant::now();
        if let Some(last) = cache.last_refresh {
            if now.saturating_duration_since(last) < self.ttl {
                return;
            }
        }
        cache.last_refresh = Some(now);
        cache.sockets.clear();
        cache.bound_ips.clear();
        cache.iface_ips = detect_live_local_ips();

        let Ok(output) = Command::new("lsof")
            .args(["-n", "-P", "-iTCP", "-iUDP", "-F", "pcuTPn"])
            .output()
        else {
            return;
        };

        let text = String::from_utf8_lossy(&output.stdout);
        let mut entries = parse_lsof_machine_output(&text);
        let mut exe_cache: HashMap<u32, Option<String>> = HashMap::new();
        for entry in &mut entries {
            let exe = exe_cache
                .entry(entry.pid)
                .or_insert_with(|| Self::pid_exe_path(entry.pid))
                .clone();
            entry.exe_path = exe;
        }
        cache.sockets = index_lsof_entries(entries);
        cache.bound_ips = collect_concrete_bound_ips(&cache.sockets);
    }
}

#[cfg(target_os = "macos")]
impl ProcessAttributor for MacosAttributor {
    fn is_system_attributor(&self) -> bool {
        true
    }

    fn resolve(&self, proto: L4Proto, local_ip: IpAddr, local_port: u16) -> Option<ProcessInfo> {
        let mut cache = self.cache.lock().ok()?;
        self.refresh_cache(&mut cache);
        let allow_wildcard =
            is_verified_local_host_ip(local_ip, &cache.bound_ips, &cache.iface_ips);
        resolve_lsof_entry_with_wildcard(
            &cache.sockets,
            proto,
            local_ip,
            local_port,
            allow_wildcard,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parses_lsof_machine_output_and_resolves_wildcard_v6_zone() {
        let fixture = "\
p1204\n\
ccurl\n\
u501\n\
f3\n\
tIPv4\n\
PTCP\n\
n192.168.1.42:54321->93.184.216.34:443\n\
f4\n\
tIPv6\n\
PUDP\n\
n[fe80::1%en0]:5353\n\
p77\n\
cmDNSResponder\n\
u65\n\
f7\n\
tIPv4\n\
PUDP\n\
n*:53\n\
f8\n\
tIPv4\n\
PTCP\n\
n*:*\n";

        let parsed = parse_lsof_machine_output(fixture);
        // Note line `curl\n` does not start with 'c' so tag 'c' starts with "url" if malformed; test strict tag parsing:
        assert_eq!(parsed.len(), 3);
        let map = index_lsof_entries(parsed);

        let tcp_v4 = resolve_lsof_entry(
            &map,
            L4Proto::Tcp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            54321,
        )
        .expect("resolved macOS tcp v4");
        assert_eq!(tcp_v4.pid, 1204);
        assert_eq!(tcp_v4.uid, 501);
        assert_eq!(tcp_v4.comm, "curl");

        let udp_v6 = resolve_lsof_entry(
            &map,
            L4Proto::Udp,
            IpAddr::V6("fe80::1".parse().expect("v6")),
            5353,
        )
        .expect("resolved macOS udp v6 with stripped zone");
        assert_eq!(udp_v6.pid, 1204);

        let wildcard = resolve_lsof_entry(
            &map,
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            53,
        )
        .expect("wildcard UDP :53 lookup");
        assert_eq!(wildcard.pid, 77);
        assert_eq!(wildcard.comm, "mDNSResponder");
    }

    #[test]
    fn non_wildcard_lsof_resolver_blocks_remote_and_multicast_peers() {
        let fixture = "\
p77\n\
cmDNSResponder\n\
u65\n\
f7\n\
tIPv4\n\
PUDP\n\
n*:5353\n";
        let map = index_lsof_entries(parse_lsof_machine_output(fixture));
        // With allow_wildcard=false (remote LAN peer), *:5353 MUST NOT match
        assert!(resolve_lsof_entry_with_wildcard(
            &map,
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(192, 168, 29, 86)),
            5353,
            false,
        )
        .is_none());
        // Multicast IP never matches even with allow_wildcard=true
        assert!(resolve_lsof_entry_with_wildcard(
            &map,
            L4Proto::Udp,
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
            5353,
            true,
        )
        .is_none());
    }

    #[test]
    fn handles_malformed_lsof_lines_without_panicking() {
        let bad = "pnotanumber\nccmd\nPTCP\nn127.0.0.1:80\n\np1\nf\nn[::invalid]:999999\n";
        assert!(parse_lsof_machine_output(bad).is_empty());
        assert!(parse_lsof_endpoint("").is_none());
        assert!(parse_lsof_endpoint("[::1").is_none());
        assert!(parse_lsof_endpoint("*:*").is_none());
    }
}
